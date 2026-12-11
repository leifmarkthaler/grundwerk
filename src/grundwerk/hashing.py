"""Content hashes with domain separation: SHA-256 over a domain tag and a canonical
JSON serialization (sorted keys, no whitespace, UTF-8). A hash identifies a version
of a record - not who wrote it, not that it is current."""
import hashlib
import json
from typing import Any


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + canonical(value)).hexdigest()
