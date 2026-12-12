# Identifiers and names

Grundwerk distinguishes two kinds of strings (since 0.1.4):

- **Machine identifiers** have a strict ASCII syntax and are checked to their end. They name things
  that authorization and storage depend on.
- **Human-readable names** are Unicode, so that a group can be called "Ärztlicher Dienst". They are
  for people only: authorization always uses ids, never names.

## Machine identifiers

| What | Rule |
|---|---|
| Policy domain (the prefix of every role, `gleitzeit.admin`) | `(?=.*[a-z0-9])[a-z0-9-]+`: lowercase ASCII letters, digits and `-`, at least one letter or digit |
| Enrollment label, node descriptor values | `[A-Za-z0-9][A-Za-z0-9 ._:+/-]{0,127}`, no `://`, no `@` |
| Ids (`hum_…`, `grp_…`) and scope names | unchanged, as before |

Every rule is applied to the whole string (`fullmatch`). In Python, `$` in a pattern applied with
`match()` also matches before a final newline, so `"gpu-a\n"` passed the node checks of 0.1.3. A test
(`tests/test_identifiers.py`) parses the source and fails on any `match()` with a `$`-anchored
pattern, and on any `isalnum()`, which accepts letters and digits of every script (`é`, `١`, `１`).

## Human-readable names

Group names (at most 100 characters) and principal labels (at most 200), when created or renamed:

- are stored in Unicode NFC: input in NFD ("A" + combining diaeresis) is stored as "Ä";
- refuse the Unicode general categories Cc (controls), Cf (format characters, including the
  bidirectional embeddings, overrides and isolates U+202A–U+202E and U+2066–U+2069), Cs (surrogates),
  Co (private use), Cn (unassigned, including noncharacters), Zl and Zp (line and paragraph separators);
- refuse leading and trailing whitespace;
- count their length after normalization, in the Python API as in the HTTP API.

Group names are unique per namespace in NFC: a group whose name equals an existing one after
normalization is refused, with the existing group's id in the message. The check runs in the same
transaction as the creation, so two equivalent names created at the same time give one group. There
is no group rename. Principal labels are not unique (as before).

### Limitations

Grundwerk supports Unicode human-readable names subject to a restrictive character policy. All
Unicode format characters (category Cf) are rejected, including the zero-width non-joiner (U+200C)
and zero-width joiner (U+200D).

These characters have legitimate linguistic uses in Persian, Indic and other writing systems, as well
as in emoji sequences. Consequently, some correctly written international names cannot be represented
under the current validation policy.

This is a deliberate restriction intended to reduce invisible-character and misleading-display risks.
It is not a comprehensive defence against Unicode confusables.

Authorization relies on stable identifiers, not display names.

Look-alike characters from different scripts (Latin "a", Cyrillic "а") are accepted in names. That is
a display risk; it is not an authorization risk, because grants reference ids.

Whether a character is unassigned (Cn) depends on the Unicode version of the Python running
Grundwerk (Python 3.11: Unicode 14.0; 3.13: Unicode 15.1). A character assigned in a newer Unicode
version is refused by an older Python. The tests use U+0378, which is unassigned in every supported
version.

## Stores written before 0.1.4

Nothing stored is renamed, normalized, merged or deleted. A policy domain registered under the old
rule stays in force, with the same digest, roles and decisions. Names are served as they are stored,
and changing another field of a principal (its status, for example) leaves its label alone.

`grundwerk doctor` reports what a store holds that would be refused as new input today. It runs one
read transaction, changes nothing, shows names with escapes (`'Ärzte'`), and reads no
credentials. Each finding is a warning (`compatibility: …`):

| Finding | What it means | How to resolve it |
|---|---|---|
| `policy domain` | A registered domain is not ASCII | It keeps working. To replace it, register a new ASCII domain with the same roles, grant them, and revoke the old grants. Changing a registered policy is a migration, never automatic. |
| `enrollment label` | An enrollment code's label passed only because it was not checked to its end | An unused code expires (at most 24 hours). A used one is a historical record; nothing to do. |
| `descriptor` | A node's descriptor value is not plain to its end | The node publishes its descriptors again (`put_resources`) with plain values; they replace the old ones. |
| `principal label` | Refused characters, surrounding whitespace, or not NFC | Rename the principal (`PATCH /v1/principals/{id}`, `rename_principal`): the new label is checked and stored in NFC. Its id and grants stay. |
| `group name` | Refused characters, surrounding whitespace, or not NFC | There is no group rename. Create a group with a valid name, add the same members and grants, then remove them from the old group. Ids of principals and grants stay. |
| `group name collision` | Two groups in one namespace are equal after NFC | Decide which one to keep. Move members and grants as above, and leave the other group empty. |

Until then, creating a group whose name equals a legacy one after normalization is refused, with
that group's id in the message.
