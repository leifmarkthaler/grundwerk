# The decision hash (contract)

Every decision Grundwerk returns - `check`, `decide_for`, `POST /v1/decisions`, and the decision
inside a refusal (401/403) - carries `decision_hash`. An application that keeps a decision as evidence
(Gleitzeit seals it with the attempt it authorized) can recompute that hash offline, without Grundwerk
and without grundwerk's code. This page is the contract. Fixed examples, computed without grundwerk:
`tests/vectors/decision-hash-v3.json` (checked in the tests against the RFC 8785 author's JavaScript
implementation as well) and `tests/vectors/decision-hash-v2.json`.

| Version | Hash text | Canonical bytes | Made by |
|---|---|---|---|
| **v3** (current) | `grundwerk:decision:v3:sha256:<64 hex>` | RFC 8785 (JCS) | 0.1.2 and later |
| v2 (legacy) | `sha256:<64 hex>` | Python sorted-key compact JSON | 0.1.0 - 0.1.1 |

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

## v3 - the calculation

```
decision_hash = "grundwerk:decision:v3:sha256:" + hex( SHA-256( "grundwerk:decision:v3" || 0x00 || JCS(body) ) )
```

- `body`: the decision object **as received**, every field - also fields a newer Grundwerk added that
  your code does not know - with `decision_hash` itself left out (the hash is never part of its own
  preimage). The domain tag and the 0x00 separator keep decision hashes apart from every other hash.
- `JCS(body)`: RFC 8785, UTF-8:
  - object keys sorted by their **UTF-16 code units** (RFC 8785 section 3.2.3) - for characters
    outside the Basic Multilingual Plane this differs from code-point order;
  - no whitespace; strings with the minimal JSON escaping of RFC 8785; **no Unicode normalization** -
    NFC and NFD of the same text are different decisions;
  - numbers as IEEE 754 doubles in ECMAScript's shortest form: `0` for `-0`, `10000000000000000` for
    1e16, `100000000000000000000` for 1e20, `1e+21`, `0.000001`, `1e-7`, `1765540800.123456`;
  - integers only within +-(2^53 - 1) - beyond that a double cannot hold them exactly.
- Refused (the hash cannot be computed; `verify_decision` answers False): NaN and infinities,
  integers beyond +-(2^53 - 1), strings that are not valid Unicode (lone surrogates).
- In Python: `grundwerk.hashing.decision_hash(body)`, `decision_canonical(body)`,
  `verify_decision(body)`; Grundwerk uses the maintained `rfc8785` package, not its own encoder. In
  JavaScript: `canonicalize` (Erdtman), as the tests do.

## v2 (legacy) - verified as before

Decisions made by 0.1.0 and 0.1.1. Their hashes keep verifying under exactly these rules; they are
never re-hashed or reinterpreted as v3.

```
decision_hash = "sha256:" + hex( SHA-256( "grundwerk:decision:v2" || 0x00 || canonical(body) ) )
canonical(body) = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                             allow_nan=False).encode("utf-8")      # Python; keys by code point
```

Floats as Python's `repr` writes them (`1e+16`, not `10000000000000000`). Reproducing v2 outside
Python means reproducing Python's `json` module - one reason for v3.

## Verification: strict dispatch

`verify_decision(body)` reads the version from the hash text and applies exactly that version's rules:

- `grundwerk:decision:v3:sha256:` + 64 lowercase hex -> v3; `sha256:` + 64 lowercase hex -> v2;
- anything else - another version (`...:v4:...`), another algorithm, wrong length, uppercase hex, no
  hash - is **not valid** (fail closed); there is no fallback to other rules;
- content that cannot be canonicalized is not valid; malformed input is a False, never an exception.

Denied, unauthenticated and unavailable decisions are hashed and verified exactly like allowed ones.

## Parsing: one meaning for every reader

The grundwerk client parses responses strictly (`grundwerk.hashing.strict_loads`): duplicate keys, numbers that overflow a double (`1e400`),
`NaN`, `Infinity` and invalid UTF-8 are refused - a decision must not mean one thing to one JSON parser
and another to the next. A malformed answer is `Unavailable`, never a decision. Do the same when you
read a kept decision back.

## Timestamps

`at` is the decision's time in seconds since the Unix epoch (UTC), a double from the authority's
clock, part of the hash - two otherwise equal decisions differ.

## Keeping a decision so that it still verifies

- Keep the body **as received, as opaque bytes or text** - the JSON text, or its JCS bytes (e.g.
  base64 in a string field). Not as a nested object that an intermediate layer decodes and re-encodes:
  Redis Lua's cjson writes 14 significant digits, which changes `at` and the hash. JCS describes the
  hash input; it does not protect a value that was already rounded before hashing.
- With the grundwerk client: `Decision.received` is the body as received (fields the client's version
  does not know included); `Decision.to_dict()` holds only the fields it knows - for a newer server's
  decision it does not verify.
- Keep the hash text with it: the version is part of the hash.

## Compatibility

- 0.1.2 servers make v3 decisions. A 0.1.2 client verifies v2 and v3.
- A 0.1.1 client receiving a v3 decision: its `verify_decision` answers False (it knows only
  `sha256:`) - an explicit non-valid result, never a silent pass. Upgrade the client. (0.1.1 was tagged
  but not uploaded to PyPI.)
- A 0.1.2 client against a 0.1.0/0.1.1 server receives v2 decisions and verifies them as v2.

## Evolution

Any change - a field added, removed or renamed, a meaning changed, another canonicalization or hash
function - gets a new tag (`grundwerk:decision:v4`) named in front of the hash. Earlier versions stay
verifiable with their own rules. Other Grundwerk hashes (policies, principals, resource descriptors,
backups) are separate formats with their own tags; they are unchanged in 0.1.2.
