"""Human-readable names - group names and principal labels (K3; criterion I5). They are Unicode
("Ärztlicher Dienst"), stored in NFC, and refuse:

- the general categories Cc (controls), Cf (format characters - zero-width characters, the byte
  order mark, soft hyphen, the bidirectional embeddings, overrides and isolates), Cs (surrogates),
  Co (private use), Cn (unassigned, including noncharacters), Zl and Zp (line and paragraph
  separators);
- leading or trailing whitespace.

The length limit applies after normalization. Names are for people; authorization uses ids, never
names.

Limits of this policy, deliberate:

- All format characters are refused, including the zero-width non-joiner (U+200C) and the
  zero-width joiner (U+200D). They have legitimate uses in Persian, Indic and other scripts and
  in emoji sequences, so some correctly written international names cannot be represented.
- It is not a defence against confusables: names from different scripts can look alike (Latin
  "a", Cyrillic "а"). That is a display risk; grants reference ids.
- Whether a character is unassigned (Cn) depends on the Unicode database of the running Python
  (3.11: Unicode 14.0, 3.13: 15.1): a character assigned in a newer version is refused by an
  older Python.

Names stored by 0.1.3 or earlier are served as they are; `problems` and `grundwerk doctor` report
the ones that would be refused today. Nothing is renamed automatically."""
import unicodedata
from typing import List

REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
GROUP_NAME_MAX = 100
LABEL_MAX = 200
NODE_LABEL_MAX = 128        # a node's label, given when it enrolls
# The HTTP API bounds the raw input generously, for request safety only: input in another
# normalization form can be longer than its NFC form (up to 4 code points per character in NFD).
# The normative limit is the core's, counted after NFC.
RAW_FACTOR = 4


def _codes(chars) -> str:
    return ", ".join(f"U+{ord(c):04X} ({unicodedata.category(c)})" for c in chars)


def problems(value, limit: int) -> List[str]:
    """What is wrong with a stored or proposed name, without changing it ([] when nothing)."""
    if not isinstance(value, str):
        return ["not a string"]
    out = []
    if not value:
        out.append("empty")
    bad = sorted({c for c in value if unicodedata.category(c) in REFUSED_CATEGORIES})
    if bad:
        out.append(f"refused characters: {_codes(bad)}")
    if value != value.strip():
        out.append("leading or trailing whitespace")
    if not bad:                                   # normalize() needs encodable text (no surrogates)
        nfc = unicodedata.normalize("NFC", value)
        if nfc != value:
            out.append("not NFC")
        if len(nfc) > limit:
            out.append(f"longer than {limit} characters")
    return out


def check(value, what: str, limit: int) -> str:
    """A new or changed name: refused with the reason, or returned in NFC."""
    found = problems(value, limit)
    found = [p for p in found if p != "not NFC"]
    if found:
        raise ValueError(f"{what} {value!r}: {'; '.join(found)}")
    return unicodedata.normalize("NFC", value)


def key(value: str) -> str:
    """The form two names are compared in: NFC (legacy names may be stored in another form)."""
    try:
        return unicodedata.normalize("NFC", value)
    except (TypeError, ValueError):
        return value
