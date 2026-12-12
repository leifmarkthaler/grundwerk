# The decision hash (contract)

Every decision Grundwerk returns - `check`, `decide_for`, `POST /v1/decisions`, and the decision
inside a refusal (401/403) - carries `decision_hash`. An application that keeps a decision as evidence
(Gleitzeit seals it with the attempt it authorized) can recompute that hash offline, without Grundwerk
and without grundwerk's code. This page is the contract. Fixed examples, computed without grundwerk:
`tests/vectors/decision-hash-v4.json` (valid and invalid) and `decision-hash-v3.json` (both checked in
the tests against the RFC 8785 author's JavaScript implementation as well), and `decision-hash-v2.json`.

| Version | Hash text | Canonical bytes | Made by |
|---|---|---|---|
| **v4** (current) | `grundwerk:decision:v4:sha256:<64 hex>` | RFC 8785 (JCS), with `context` and `nonce` under the v4 rules | 0.1.5 and later |
| v3 | `grundwerk:decision:v3:sha256:<64 hex>` | RFC 8785 (JCS) | 0.1.2 - 0.1.4 |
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

## v4 - operation-bound decisions (0.1.5)

A caller can bind a decision to one operation: `check`, `decide_for`, `POST /v1/decisions` and the
clients' `decide` take an optional **`context`** (a small JSON object naming the operation) and an
optional **`nonce`** (a fresh random value per operation). Both are echoed in the decision and covered
by its hash. Gleitzeit puts into the context the action, the resource, the run, task and attempt, the
input and definition digests, the initiator and the delegation reference.

### What a v4 decision attests - and what not

It attests: *requester Q (for `decide_for`) asked about credential X, with context C and nonce N;
Grundwerk authenticated X as principal P and decided outcome O for roles R on scope S, at store state
(authority, store, generation, revision), at time `at` on Grundwerk's clock.*

It does **not** attest:

- **that the context is true.** Context and nonce are **not evaluated**: policy evaluation ignores
  them, the outcome is the same with or without them; they are echoed, never interpreted. Grundwerk
  does not know whether the run, task or attempt exists, or whether a digest matches anything;
- that the nonce is random or unused (see single use below);
- that the decision is still current: it reflects the store at its recorded revision; a revocation
  committed at a later revision is not reflected. Whether a committed revocation survives a crash
  depends on Redis persistence - `appendfsync always` where revocations matter (`grundwerk doctor`
  warns otherwise; [identity](identity.md));
- that a Grundwerk authority issued it (content consistency only, as for every version).

**Single use is the caller's duty.** Grundwerk stores no nonce and refuses no repeat: the same nonce in
two requests gives two decisions. The caller marks a nonce consumed atomically with admitting the
operation (Gleitzeit does so), and rejects a second use.

**Nothing is stored or logged.** Grundwerk keeps no decision, context or nonce: decisions are
returned, not written to its store or its log, and Grundwerk writes no log lines about them. Its error
responses and exception messages name the rule that was broken, never a value of the request. (The
decision in a 401/403/503 response is the answer to the caller, with its echo - not a diagnostic.)

### The calculation

```
decision_hash = "grundwerk:decision:v4:sha256:" + hex( SHA-256( "grundwerk:decision:v4" || 0x00 || JCS(body) ) )
```

Exactly v3's construction (below) with its own tag, and with two requirements on `body` (the decision
without `decision_hash`):

- it has the keys `context` and `nonce` - `null` when not given. Every decision made by 0.1.5 or
  later is v4, also one without context or nonce;
- their values satisfy the rules below. A v4 decision that breaks any of them does not verify.

### The rules (normative; frozen with the tag)

These rules are part of v4: a verifier in any language implements them from this section. **They do
not change under the tag `grundwerk:decision:v4`** - any change to them is a new tag.

**Context**: `null`, or a JSON object, where:

| Rule | Bound |
|---|---|
| Value types | object, array, string, integer, `true`, `false`, `null` - **no non-integer numbers** (a value parsed as a floating-point number, also `1.0` or `-0.0`, is refused) |
| Integers | within -(2^53 - 1) and +(2^53 - 1) inclusive |
| Depth | objects **and** arrays each count one level; the context object itself is depth 1; at most **4** (so `{"a": {"b": {"c": {}}}}` and `{"a": [[[]]]}` are depth 4, one more container is 5 and refused) |
| Keys | each key fully matches `[a-z0-9_.-]{1,64}` (ASCII) |
| Keys per object | at most **32** |
| Keys in the whole context | at most **64**, counting the keys of every object at every depth |
| Arrays | at most **32** elements |
| Strings | at most **512 code points** (not UTF-16 units, not bytes); valid Unicode (no lone surrogates, U+D800 to U+DFFF); none of the code points **U+0000 to U+001F, U+007F, U+0080 to U+009F**. Every other code point is allowed and kept byte-exact - no normalization, and no rule based on Unicode categories, so verifiers with different Unicode versions agree |
| Size | the RFC 8785 serialization of the context (UTF-8) is at most **4096 bytes** |

**Nonce**: `null`, or a string fully matching `[A-Za-z0-9_-]{22,64}` (base64url without padding; 22
characters carry 132 bits, enough for the at least 128 random bits the caller generates). Grundwerk
checks the format only.

An invalid context or nonce in a request is **refused as an error** - `ValueError` in Python, 400 or
422 over HTTP - before any transaction; never coerced, truncated or normalized, never turned into a
decision of any outcome. Over HTTP, `/v1/decisions` also bounds its request before parsing it: the
body size while reading (1 MiB by default), the bracket nesting (at most 8, outside strings) by a
single pass over the bytes, linear in their length for any input, then a strict parse (duplicate keys,
NaN, Infinity, numbers beyond a double and invalid UTF-8 refused) - off the event loop.

### The echo, and how to compare it

In Python, the context inside a `Decision` is an **immutable snapshot**: read-only mappings and tuples,
sharing nothing with the objects the caller passed (changing those afterwards changes nothing).
`to_dict()` and the client's `received` give plain copies. The `Decision` object itself is an ordinary
mutable dataclass - its fields can be reassigned, and a changed decision no longer verifies. Keep and
compare the received body, not a modified object.

The decision carries the context **in canonical form**: the value as parsed, so key order and
whitespace are not preserved and `-0` (an integer literal) becomes `0`. Compare canonically:

```
JCS(context sent) == JCS(context in the decision)     and     nonce sent == nonce in the decision
```

The grundwerk client does this for you: every answer must first have a decision's structure (the
required fields `outcome` - one of the four -, `reason`, `scope`, `roles_asked`, and the known fields
with their types, including inside `store`, `principal` and `requester`, and what each outcome must
carry - see [the client](identity.md#the-client)); v4 hashes are not signatures, so a correctly hashed body is not yet a decision.
When you pass `context` and/or `nonce`, `decide` accepts an answer only if it carries a valid v4 hash, the canonically equal context and the identical nonce -
otherwise it raises `Unavailable`, never returning an unbound decision. Evidence attached to errors is
checked the same way: the decision in a 401/403 (`NotAuthorized.decision`) or a 503
(`Unavailable.decision`) is the received one only if it passes; otherwise a placeholder whose reason
starts with `evidence rejected:`, without a hash and without a received body.

Fixed examples: `tests/vectors/decision-hash-v4.json` - valid ones (every outcome, the depth, size and
integer boundaries, `-0`, null fields) and invalid ones, each with the rule it breaks.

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
- In Python: `grundwerk.hashing.decision_hash(body, "v3")`, `decision_canonical(body, "v3")`,
  `verify_decision(body)`; Grundwerk uses the maintained `rfc8785` package, not its own encoder. In
  JavaScript: `canonicalize` (Erdtman), as the tests do. Since 0.1.5 `decision_hash(body)` without a
  version computes **v4**; name `"v3"` to compute a v3 hash. Verification is unaffected - it reads the
  version from the hash.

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

- `grundwerk:decision:v4:sha256:` + 64 lowercase hex -> v4; `grundwerk:decision:v3:sha256:` + 64
  lowercase hex -> v3; `sha256:` + 64 lowercase hex -> v2;
- anything else - another version (`...:v5:...`), another algorithm, wrong length, uppercase hex, no
  hash - is **not valid** (fail closed); there is no fallback to other rules. The tag is inside the
  hashed bytes, so one body cannot verify under two versions: a v4 hash relabelled as v3, or the
  reverse, does not verify;
- content that cannot be canonicalized is not valid; malformed input is a False, never an exception.

Denied, unauthenticated and unavailable decisions are hashed and verified exactly like allowed ones.

## Parsing: one meaning for every reader

The grundwerk client parses responses strictly (`grundwerk.hashing.strict_loads`, after a linear
nesting scan - at most 32 levels - and within a size cap, `hashing.bounded_loads`): duplicate keys, numbers that overflow a double (`1e400`),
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

- **0.1.5 servers make v4 decisions** - all of them, with `context` and `nonce` `null` when not given.
- **A client of 0.1.4 or earlier** against a 0.1.5 server: it still reads decisions (`allowed`,
  `principal`, the unknown fields kept in `received`), but `verify_decision` answers **False** for a v4
  hash - an unknown version there (strict dispatch) - and it cannot send a context or nonce. A
  Gleitzeit pinned to 0.1.4 that verifies decisions therefore fails closed; one that does not verify
  would act on decisions it cannot check. Gleitzeit 0.6.0 needs 0.1.5 or later. (Gleitzeit 0.5.9 does
  not consume decisions.)
- **A 0.1.5 client against a 0.1.4 server**: an unbound request works as before (v3 decisions, which it
  verifies); a bound request (context or nonce) is refused as `Unavailable` - the old server rejects
  the fields or answers without them, and an unbound answer is never returned.
- 0.1.2 servers make v3 decisions. A 0.1.2 client verifies v2 and v3.
- A 0.1.1 client receiving a v3 decision: its `verify_decision` answers False (it knows only
  `sha256:`) - an explicit non-valid result, never a silent pass. Upgrade the client. (0.1.1 was tagged
  but not uploaded to PyPI.)
- A 0.1.2 client against a 0.1.0/0.1.1 server receives v2 decisions and verifies them as v2.

## Evolution

Any change - a field added, removed or renamed, a meaning changed, another canonicalization or hash
function, or any of v4's rules - gets a new tag named in front of the hash. Earlier versions stay
verifiable with their own rules. Other Grundwerk hashes (policies, principals, resource descriptors,
backups) are separate formats with their own tags; they are unchanged in 0.1.5.
