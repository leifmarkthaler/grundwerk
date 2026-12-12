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

Group names (at most 100 characters), principal labels (at most 200) and the label a node gives when
it enrolls (at most 128), when created or renamed:

- are stored in Unicode NFC: input in NFD ("A" + combining diaeresis) is stored as "Ä";
- refuse the Unicode general categories Cc (controls), Cf (format characters, including the
  bidirectional embeddings, overrides and isolates U+202A–U+202E and U+2066–U+2069), Cs (surrogates),
  Co (private use), Cn (unassigned, including noncharacters), Zl and Zp (line and paragraph separators);
- refuse leading and trailing whitespace;
- count their length after normalization. The core applies the limit, so the Python API and the HTTP
  API agree. The HTTP API also bounds the raw input, for request safety only, at four times the
  limit: no character decomposes into more than four code points, so every input whose NFC form fits
  the limit passes that bound (100 × "Ä" typed in NFD is 200 code points and is accepted as a
  100-character name).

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
read transaction, changes nothing, and shows names with escapes (`'A\u0308rzte'`). It does not read the
credentials table. Enrollment records are read whole, their verifier with them, but only their id
and label are used; nothing secret appears in a finding. Each finding is a warning
(`compatibility: …`):

| Finding | What it means | How to resolve it |
|---|---|---|
| `policy domain` | A registered domain is not ASCII | It keeps working (below: how its application builds its policy). To replace it, register a new ASCII domain with the same roles, grant them, and revoke the old grants. Changing a registered policy is a migration, never automatic. |
| `enrollment label` | An enrollment code's label passed only because it was not checked to its end | An unused code expires (at most 24 hours). A used one is a historical record; nothing to do. |
| `descriptor` | A node's descriptor value is not plain to its end | The node publishes its descriptors again (`put_resources`) with plain values; they replace the old ones. |
| `principal label` | Refused characters, surrounding whitespace, or not NFC | Rename the principal (`PATCH /v1/principals/{id}`, `rename_principal`): the new label is checked and stored in NFC. Its id and grants stay. |
| `group name` | Refused characters, surrounding whitespace, or not NFC | There is no group rename. Create a group with a valid name, add the same members, grant the new group the same roles, then remove the members from the old group and revoke its grants. Principal ids stay. The new group and its grants have new ids: the permissions are equivalent, the grant records are new ones. |
| `group name collision` | Two groups in one namespace are equal after NFC | Decide which one to keep. Move members and grants as above, and leave the other group empty. |

Until then, creating a group whose name equals a legacy one after normalization is refused, with
that group's id in the message.

### An application whose domain is a legacy one

An application passes its policy to `Authority(store, policy)`, which compares it with the registered
one. `Policy(...)` and `Policy.from_dict(...)` apply today's rule and refuse a non-ASCII domain. An
application whose domain was registered before 0.1.4 (say `café`) therefore builds its policy with
`Policy.load(...)`, which applies the rule of 0.1.3 and is meant for policies already registered:

```python
policy = Policy.load({"domain": "café", "administers": {"café.admin": ["café.admin", "café.runner"]},
                      "bootstrap_role": "café.admin", "version": "cafe-roles/1"})
authority = Authority(store, policy)      # opens: the digest equals the registered policy's
```

`Policy.load` registers nothing: `bootstrap` and `register_domain` refuse a non-ASCII domain however
the policy was built.
