"""Content hashes with domain separation: SHA-256 over a domain tag and a canonical
JSON serialization (sorted keys, no whitespace, UTF-8). A hash identifies a version
of a record - not who wrote it, not that it is current."""
import hashlib
import hmac
import json
import re
from typing import Any, Mapping, Optional, Tuple


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + canonical(value)).hexdigest()


# ---------------------------------------------------------------- decisions (docs/decision-hash.md)
#
# v4 (0.1.5, current): v3's construction with its own tag; the body always has `context` and
#   `nonce` (null when not given), which must satisfy the v4 rules (check_context, check_nonce).
#   Identifier "grundwerk:decision:v4:sha256:<hex>".
# v3 (0.1.2-0.1.4): RFC 8785 (JCS, the maintained `rfc8785` package), identifier
#   "grundwerk:decision:v3:sha256:<hex>" - reproducible in any language.
# v2 (0.1.0-0.1.1, legacy): Python's sorted-key compact JSON, identifier "sha256:<hex>" - still
#   verified exactly as before, never reinterpreted.

DECISION_TAG_V2 = "grundwerk:decision:v2"
DECISION_TAG_V3 = "grundwerk:decision:v3"
DECISION_TAG_V4 = "grundwerk:decision:v4"
DECISION_TAG = DECISION_TAG_V4                     # what new decisions get
_V3_PREFIX = DECISION_TAG_V3 + ":sha256:"
_V4_PREFIX = DECISION_TAG_V4 + ":sha256:"
_HEX = frozenset("0123456789abcdef")


def _preimage(body: Mapping[str, Any]) -> dict:
    if not isinstance(body, Mapping):
        raise TypeError("a decision is a JSON object")
    return {k: v for k, v in body.items() if k != "decision_hash"}


def decision_canonical(body: Mapping[str, Any], version: str = "v4") -> bytes:
    """The bytes a decision's hash is computed over (`decision_hash` left out). v3: RFC 8785 - refuses
    NaN/infinities, integers beyond +-(2^53-1) and strings that are not valid Unicode (lone
    surrogates). v2: the legacy encoding."""
    rest = _preimage(body)
    if version == "v4":
        if "context" not in rest or "nonce" not in rest:
            raise ValueError("a v4 decision has the fields context and nonce")
        check_context(rest["context"])
        check_nonce(rest["nonce"])
        version = "v3"                              # the same canonical form; the tag differs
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


def decision_hash(body: Mapping[str, Any], version: str = "v4") -> str:
    """The hash of a decision: `body` as received (every field, also ones this version does not know),
    `decision_hash` itself left out. Default: v4, what new decisions get (until 0.1.4: v3)."""
    tag = {"v4": DECISION_TAG_V4, "v3": DECISION_TAG_V3, "v2": DECISION_TAG_V2}.get(version)
    if tag is None:
        raise ValueError(f"unknown decision hash version {version!r}")
    hexd = hashlib.sha256(tag.encode("utf-8") + b"\x00" + decision_canonical(body, version)).hexdigest()
    return {"v4": _V4_PREFIX, "v3": _V3_PREFIX}.get(version, "sha256:") + hexd


def decision_hash_version(h: Any) -> Optional[str]:
    """"v4", "v3", "v2", or None for anything else (an unknown version, a malformed hash)."""
    if not isinstance(h, str):
        return None
    for prefix, version in ((_V4_PREFIX, "v4"), (_V3_PREFIX, "v3"), ("sha256:", "v2")):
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


# ---------------------------------------------------------------- context and nonce (v4; docs/decision-hash.md)
#
# The bounds are part of decision hash v4 and frozen with its tag: a v4 decision whose context or
# nonce breaks them does not verify, so changing any of them is a new tag. Every rule is about code
# points and fixed ranges - none depends on the Unicode database (a verifier on any Python agrees).

CONTEXT_MAX_BYTES = 4096            # of the RFC 8785 (UTF-8) serialization of the context
CONTEXT_MAX_DEPTH = 4               # objects and arrays are one level each; the context object is 1
CONTEXT_MAX_KEYS_PER_OBJECT = 32
CONTEXT_MAX_KEYS = 64               # in the whole context, nested objects included
CONTEXT_MAX_ARRAY = 32
CONTEXT_MAX_STRING = 512            # code points
CONTEXT_MAX_INT = 2 ** 53 - 1
_CONTEXT_KEY = re.compile(r"[a-z0-9_.-]{1,64}")
_NONCE = re.compile(r"[A-Za-z0-9_-]{22,64}")
# U+0000-U+001F, U+007F, U+0080-U+009F - written as ranges, not as a Unicode category
_REFUSED_CHARACTERS = re.compile("[\u0000-\u001f\u007f\u0080-\u009f]")


class ContextError(ValueError):
    """A context or nonce outside the v4 rules - an error, never a decision. Its message names the
    rule, never the value."""


def _context_string(s: str) -> str:
    if len(s) > CONTEXT_MAX_STRING:
        raise ContextError(f"context: a string longer than {CONTEXT_MAX_STRING} code points")
    if _REFUSED_CHARACTERS.search(s):
        raise ContextError("context: a string with a character in U+0000-U+001F, U+007F or U+0080-U+009F")
    if any(0xD800 <= ord(c) <= 0xDFFF for c in s):
        raise ContextError("context: a string that is not valid Unicode (a lone surrogate)")
    return str(s)


def check_context(value: Any) -> Optional[dict]:
    """A context under the v4 rules, as a new plain copy (dicts, lists, str, int, bool, None) that
    shares nothing with `value`; None stays None. Anything else raises ContextError."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ContextError("context: a JSON object or null")
    keys = [0]

    def walk(v: Any, depth: int) -> Any:
        if v is None or isinstance(v, bool):
            return v
        if isinstance(v, int):
            if not -CONTEXT_MAX_INT <= v <= CONTEXT_MAX_INT:
                raise ContextError("context: an integer outside +-(2^53-1)")
            return int(v)
        if isinstance(v, str):
            return _context_string(v)
        if isinstance(v, (dict, list)):
            if depth > CONTEXT_MAX_DEPTH:
                raise ContextError(f"context: nested deeper than {CONTEXT_MAX_DEPTH} levels")
            if isinstance(v, list):
                if len(v) > CONTEXT_MAX_ARRAY:
                    raise ContextError(f"context: an array of more than {CONTEXT_MAX_ARRAY} elements")
                return [walk(x, depth + 1) for x in v]
            if len(v) > CONTEXT_MAX_KEYS_PER_OBJECT:
                raise ContextError(f"context: an object with more than {CONTEXT_MAX_KEYS_PER_OBJECT} keys")
            keys[0] += len(v)
            if keys[0] > CONTEXT_MAX_KEYS:
                raise ContextError(f"context: more than {CONTEXT_MAX_KEYS} keys in all")
            out = {}
            for k, x in v.items():
                if not isinstance(k, str) or not _CONTEXT_KEY.fullmatch(k):
                    raise ContextError("context: a key outside [a-z0-9_.-]{1,64}")
                out[str(k)] = walk(x, depth + 1)
            return out
        if isinstance(v, float):
            raise ContextError("context: a number that is not an integer (no floats)")
        raise ContextError("context: values are objects, arrays, strings, integers, true, false or null")

    copy = walk(value, 1)
    import rfc8785
    if len(rfc8785.dumps(copy)) > CONTEXT_MAX_BYTES:
        raise ContextError(f"context: more than {CONTEXT_MAX_BYTES} bytes in canonical form")
    return copy


def check_nonce(value: Any) -> Optional[str]:
    """A nonce under the v4 rules (base64url without padding, 22-64 characters), or None."""
    if value is None:
        return None
    if not isinstance(value, str) or not _NONCE.fullmatch(value):
        raise ContextError("nonce: 22 to 64 characters of base64url ([A-Za-z0-9_-], no padding)")
    return str(value)


def freeze(value: Any) -> Any:
    """A read-only deep copy: objects become read-only mappings, arrays tuples."""
    from types import MappingProxyType
    if isinstance(value, Mapping):
        return MappingProxyType({k: freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(freeze(v) for v in value)
    return value


def thaw(value: Any) -> Any:
    """A plain deep copy (dicts and lists) of a frozen or plain JSON value."""
    if isinstance(value, Mapping):
        return {k: thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw(v) for v in value]
    return value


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


def scan_nesting(raw: bytes, limit: int) -> Tuple[bool, int]:
    """(bracket depth of `raw` stays within `limit`, bytes examined). One pass over the bytes, each
    looked at once, constant extra space; any byte sequence - malformed JSON, unterminated strings,
    runs of backslashes or quotes, bytes that are not UTF-8 - takes time linear in its length. Strings
    are skipped (a backslash escapes the next byte); brackets outside strings are counted. It judges
    only the depth: validity is the strict parser's job. Used by the server for requests and by the
    clients and the node agent for answers, before any JSON parser runs."""
    depth, in_string, escaped, examined = 0, False, False, 0
    for b in raw:
        examined += 1
        if in_string:
            if escaped:
                escaped = False
            elif b == 0x5C:                  # backslash
                escaped = True
            elif b == 0x22:                  # quote
                in_string = False
        elif b == 0x22:
            in_string = True
        elif b == 0x5B or b == 0x7B:         # [ {
            depth += 1
            if depth > limit:
                return False, examined
        elif b == 0x5D or b == 0x7D:         # ] }
            depth -= 1
    return True, examined


def bounded_loads(raw, limit: int) -> Any:
    """strict_loads after the linear nesting scan: deeper than `limit` is a ValueError before any parser
    runs; a RecursionError the parser might still raise is a ValueError too (second line of defence)."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "surrogatepass")
    if not scan_nesting(bytes(raw), limit)[0]:
        raise ValueError(f"nested deeper than {limit}")
    try:
        return strict_loads(raw)
    except RecursionError:
        raise ValueError(f"nested too deeply to parse") from None
