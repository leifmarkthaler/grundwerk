"""Content hashes with domain separation: SHA-256 over a domain tag and a canonical
JSON serialization (sorted keys, no whitespace, UTF-8). A hash identifies a version
of a record - not who wrote it, not that it is current."""
import hashlib
import hmac
import json
from typing import Any, Mapping


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + canonical(value)).hexdigest()


# ---------------------------------------------------------------- decisions (docs/decision-hash.md)

DECISION_TAG = "grundwerk:decision:v2"


def decision_hash(body: Mapping[str, Any]) -> str:
    """The hash of a decision: `body` as received (every field, also ones this version does not
    know), `decision_hash` itself left out. Non-finite numbers are refused - a decision has none."""
    rest = {k: v for k, v in body.items() if k != "decision_hash"}
    data = json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return "sha256:" + hashlib.sha256(DECISION_TAG.encode("utf-8") + b"\x00" + data.encode("utf-8")).hexdigest()


def verify_decision(body: Mapping[str, Any]) -> bool:
    """Does the decision's `decision_hash` match its content? Content consistency only: anyone can
    compute this hash - it does not show that a Grundwerk authority issued the decision."""
    h = body.get("decision_hash")
    if not isinstance(h, str) or not h.startswith("sha256:"):
        return False
    try:
        return hmac.compare_digest(h, decision_hash(body))
    except (TypeError, ValueError):
        return False
