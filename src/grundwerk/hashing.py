"""Content hashes with domain separation: SHA-256 over a domain tag and a canonical
JSON serialization (sorted keys, no whitespace, UTF-8). A hash identifies a version
of a record - not who wrote it, not that it is current."""
import hashlib
import hmac
import json
from typing import Any, Mapping, Optional


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + canonical(value)).hexdigest()


# ---------------------------------------------------------------- decisions (docs/decision-hash.md)
#
# v3 (0.1.2, current): RFC 8785 (JCS, the maintained `rfc8785` package), identifier
#   "grundwerk:decision:v3:sha256:<hex>" - reproducible in any language.
# v2 (0.1.0-0.1.1, legacy): Python's sorted-key compact JSON, identifier "sha256:<hex>" - still
#   verified exactly as before, never reinterpreted.

DECISION_TAG_V2 = "grundwerk:decision:v2"
DECISION_TAG_V3 = "grundwerk:decision:v3"
DECISION_TAG = DECISION_TAG_V3                     # what new decisions get
_V3_PREFIX = DECISION_TAG_V3 + ":sha256:"
_HEX = frozenset("0123456789abcdef")


def _preimage(body: Mapping[str, Any]) -> dict:
    if not isinstance(body, Mapping):
        raise TypeError("a decision is a JSON object")
    return {k: v for k, v in body.items() if k != "decision_hash"}


def decision_canonical(body: Mapping[str, Any], version: str = "v3") -> bytes:
    """The bytes a decision's hash is computed over (`decision_hash` left out). v3: RFC 8785 - refuses
    NaN/infinities, integers beyond +-(2^53-1) and strings that are not valid Unicode (lone
    surrogates). v2: the legacy encoding."""
    rest = _preimage(body)
    if version == "v3":
        import rfc8785
        try:
            return rfc8785.dumps(rest)
        except rfc8785.CanonicalizationError as e:
            raise ValueError(f"not canonicalizable (RFC 8785): {e}") from e
    if version == "v2":
        return json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    raise ValueError(f"unknown decision hash version {version!r}")


def decision_hash(body: Mapping[str, Any], version: str = "v3") -> str:
    """The hash of a decision: `body` as received (every field, also ones this version does not know),
    `decision_hash` itself left out. Default: v3, what new decisions get."""
    tag = {"v3": DECISION_TAG_V3, "v2": DECISION_TAG_V2}.get(version)
    if tag is None:
        raise ValueError(f"unknown decision hash version {version!r}")
    hexd = hashlib.sha256(tag.encode("utf-8") + b"\x00" + decision_canonical(body, version)).hexdigest()
    return (_V3_PREFIX if version == "v3" else "sha256:") + hexd


def decision_hash_version(h: Any) -> Optional[str]:
    """"v3", "v2", or None for anything else (an unknown version, a malformed hash)."""
    if not isinstance(h, str):
        return None
    for prefix, version in ((_V3_PREFIX, "v3"), ("sha256:", "v2")):
        if h.startswith(prefix):
            rest = h[len(prefix):]
            return version if len(rest) == 64 and set(rest) <= _HEX else None
    return None


def verify_decision(body: Mapping[str, Any]) -> bool:
    """Does the decision's `decision_hash` match its content - under the rules its hash names? An
    unknown version, a malformed hash or content that cannot be canonicalized is a mismatch (False),
    never an error. Content consistency only: anyone can compute this hash - it does not show that a
    Grundwerk authority issued the decision."""
    try:
        h = body.get("decision_hash")
        version = decision_hash_version(h)
        return version is not None and hmac.compare_digest(h, decision_hash(body, version))
    except (TypeError, ValueError, AttributeError):
        return False


# ---------------------------------------------------------------- strict JSON at the parsing boundary

class DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise DuplicateKey(f"duplicate key {k!r} - ambiguous JSON")
        out[k] = v
    return out


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def _finite(text):
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError(f"number {text[:40]} overflows a double")      # 1e400 would become infinity
    return value


def strict_loads(data) -> Any:
    """JSON as Grundwerk's client reads responses: duplicate keys, NaN, Infinity and numbers that overflow
    a double (1e400) refused (ValueError) - a decision must mean one thing to every reader."""
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8")
    return json.loads(data, object_pairs_hook=_no_duplicates, parse_constant=_no_constant, parse_float=_finite)
