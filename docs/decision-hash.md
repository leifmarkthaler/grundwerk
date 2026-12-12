# The decision hash (contract, `grundwerk:decision:v2`)

Every decision Grundwerk returns - `check`, `decide_for`, `POST /v1/decisions`, and the decision
inside a refusal (401/403) - carries `decision_hash`. An application that keeps a decision as evidence
(Gleitzeit seals it with the attempt it authorized) can recompute that hash offline, without Grundwerk
and without grundwerk's code. This page is the contract; `tests/vectors/decision-hash-v2.json` holds
fixed examples computed without grundwerk.

## What the hash shows - and what not

- It shows **content consistency**: the decision kept is the decision as its hash says, byte for byte.
- It does **not** show who issued it. Anyone can compute it; it is not a signature. That a Grundwerk
  authority made the decision rests on the authenticated channel it was received over and on the
  application that recorded it.
- It does not make a decision current: a decision is about one state of one store (`store`:
  authority, store, generation, revision) at one time (`at`). An allow recorded yesterday authorizes
  nothing today - ask again.
- Decisions are not stored in Grundwerk (they are reads): the hash identifies a decision, it cannot be
  looked up later. Whoever needs it later keeps the whole body.

## The calculation

```
decision_hash = "sha256:" + hex( SHA-256( "grundwerk:decision:v2" || 0x00 || canonical(body) ) )
```

- `body`: the decision object **as received**, every field - also fields a newer Grundwerk added that
  your code does not know - with `decision_hash` itself left out.
- `canonical(body)`: JSON with
  - object keys sorted by Unicode code point, at every level;
  - no whitespace (`,` and `:` as separators);
  - strings as UTF-8, not escaped to `\uXXXX` (except what JSON requires: `"`, `\` and control
    characters, escaped as Python's `json` module does - `\n`, `\u0000` etc.); no Unicode
    normalization - text is hashed as given;
  - `null`, `true`, `false` as JSON writes them; arrays in their order (Grundwerk sorts the lists it
    returns: `roles_asked`, `matched_grants`, `matched_roles`);
  - numbers as Python's `json` module writes them: integers in decimal (`revision`), floats as the
    shortest text that reads back as the same IEEE 754 double (`repr`): `0.0`, `1765540800.123456`,
    `1e+16`. NaN and infinities never occur and are refused.
- In Python: `json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
  allow_nan=False).encode("utf-8")`; or `grundwerk.hashing.decision_hash(body)` and
  `grundwerk.hashing.verify_decision(body)`.

## Timestamps

`at` is the decision's time in seconds since the Unix epoch (UTC), a float from the authority's clock -
part of the hash, so two otherwise equal decisions differ.

## Keeping a decision so that it still verifies

- Keep the body as received: the JSON text, or the parsed object re-serialized by a JSON library that
  keeps doubles exact. **Not** through an encoder that shortens numbers: Redis Lua's cjson writes 14
  significant digits, which changes `at` and the hash.
- With the grundwerk client: `Decision.received` is the body as received (fields the client's version
  does not know included); `Decision.to_dict()` holds only the fields it knows - for a newer server's
  decision it does not verify.
- JavaScript and other languages whose JSON numbers are doubles: integers stay exact below 2^53;
  `revision` is well below.

## Evolution

- `v2` is this calculation and this set of fields. A hash starting with `sha256:` is a v2 hash.
- Any change - a field added, removed or renamed, a meaning changed, another canonicalization - gets
  a new tag (`grundwerk:decision:v3`), and its hashes name it in front
  (`grundwerk:decision:v3:sha256:...`), so a verifier sees which rules apply. v2 hashes stay
  verifiable with these rules.
- Verifiers recompute over the body as received, so a field added under a new tag never breaks the
  verification of a decision kept under the old one.
