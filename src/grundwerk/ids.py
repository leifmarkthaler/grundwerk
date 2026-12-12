"""Opaque, immutable identifiers. A prefix says what kind of record an id names; the
rest is random - never derived from a name, a hostname or anything self-reported."""
import re
import secrets

PREFIX = {
    "authority": "auth",
    "store": "sto",
    "human": "hum",
    "service": "svc",
    "worker": "wkr",
    "node": "nod",
    "enrollment": "enr",
    "session": "ses",
    "group": "grp",
    "grant": "grt",
    "credential": "crd",
    "generation": "gen",
}
_ID = re.compile(r"^[a-z]{3,4}_[0-9a-f]{16}$")


def new_id(kind: str) -> str:
    return f"{PREFIX[kind]}_{secrets.token_hex(8)}"


def is_id(value: str, kind: str = None) -> bool:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        return False
    return kind is None or value.startswith(PREFIX[kind] + "_")
