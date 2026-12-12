# Changelog

## 0.1.7 - unreleased

Client and agent hardening after an outside review of 0.1.6, under the 0.1.x freeze (criteria GW-C1 to
GW-C8 unchanged). Nothing changes on the server's side: the v4 hash contract, the context and nonce
bounds, policy evaluation, the store schema and the decisions the server emits are as in 0.1.6.

- **OUT-F1: bounded parsing of every answer.** A deeply nested answer (100,000 levels) raised
  `RecursionError` in `decide`, `whoami`, `principals` and in the node agent. Now every answer is read
  within a size cap - 16 MiB by default in the clients (`max_response_bytes`), 1 MiB in the agent;
  reading stops once over it - and nested at most 32 deep, checked by a linear scan before any JSON
  parser runs, with the parser's depth error caught as a second line of defence. A body that cannot be
  read is `Unavailable` in the clients **whatever the status**, `AgentError` in the agent, which then
  writes nothing. The scan is the server's, now shared (`hashing.scan_nesting`, `hashing.bounded_loads`).
- **GW-017-GPT-01 (second auditor; reproduced by both): the agent acted on a 401 before reading it.**
  On a pending rotation, a confirmation answered 401 deleted `token.new` and started over before the
  body was parsed - a truncated or too-deep 401 counted as "pending credential expired". Now every
  agent answer is bounded and parsed before anything acts on it: an unreadable 401 (invalid JSON,
  deeper than 32, over 1 MiB, not a JSON object) is an `AgentError` after the first request, `token`
  and `token.new` unchanged; a readable 401 keeps the designed recovery.
- **GW-017-GPT-02 (second auditor; reproduced by both): unreadable error bodies became status
  exceptions** - `NotAuthorized` for 401/403 (bound requests too), `ValueError`, `NotFound`, `Conflict`
  for 400/404/409/422. Now a body that cannot be parsed is `Unavailable` whatever the status. Unchanged:
  an error without a body, or a parsed body without a decision, keeps its status's mapping; a parsed
  decision that contradicts its status is the `evidence rejected` placeholder in the status's exception.
- **OUT-F2: outcome-specific fields.** A correctly hashed `allowed` decision without principal and
  store was accepted, and revision tracking skipped. Now: `allowed` must carry a principal, a store
  identity and non-empty matched grants and roles; `denied` a principal and a store identity;
  `unauthenticated` a store identity and no principal; `unavailable` nothing. For every hash version -
  every server since 0.1.0 emits these. Three synthetic hash examples (v2 "a field this version does not
  know", v2 "unauthenticated, nulls", v3 "unauthenticated, nulls, zero time") still verify but are
  refused by the client. A 200 with `unavailable` stays accepted (documented).
- **OUT-F3: evidence agrees with the status.** A 403 carrying a valid `allowed` decision kept it as
  evidence. Now a decision attached to a 401 must be `unauthenticated`, to a 403 `denied`, to a 503
  `unavailable` - otherwise the `evidence rejected` placeholder; the exception keeps its type.

## 0.1.6 - 2026-12-12

A defect fix under the 0.1.x freeze, judged against the same criteria (GW-C1 to GW-C8). **0.1.5 is
affected; use 0.1.6.**

- **GW-015-GPT-01 (second auditor; reproduced by both auditors): the clients did not check the fields
  inside a decision's `store`, `principal` and `requester`.** A correctly hashed decision with
  `store.revision` `"42"` raised a `TypeError` in the revision tracking instead of `Unavailable`; with
  `true` it was accepted and `True` tracked as a revision; in a 401/403/503 such a decision was kept as
  evidence. Now each nested object, when present, must be complete and typed: `store` -
  `authority_id`, `store_id`, `generation` strings, `revision` an integer (not a boolean, not
  converted); `principal` - `authority_id`, `id`, `kind` strings; `requester` - such a `principal` and
  `matched_grants` a list of strings. Absent or `null` stays valid where an outcome has none; unknown
  extra fields stay allowed. A malformed answer is `Unavailable`; malformed evidence becomes the
  `evidence rejected` placeholder.
- **Revision tracking sees only validated decisions** and compares only validated integers: a rejected
  answer neither raises the tracked revision nor signals a rollback.
- **Other answers:** `whoami` (it identifies someone) is checked fully; `authority()` - the authority's
  and the caller's identity - fully; administrative answers by their outer type only (documented as not
  validated field by field); ids the client returns must be strings. Malformed: `Unavailable`, never
  another exception.
- **GW-016-GPT-01 (second auditor; reproduced by both auditors): `whoami` accepted a principal record
  missing `namespace` or `created_at`** - a missing namespace read as an explicitly unscoped identity.
  Every key a server emits is now required: `namespace` present (a string or `null`), `created_at`
  present (a number, not a boolean, not `null`).
- **The node agent** parses the controller's answers strictly and checks the token, node id, authority
  id and session it keeps before writing anything: malformed is an `AgentError`, and nothing is written.
- Unchanged: the v4 hash contract, the context and nonce bounds, policy evaluation, the store schema.

## 0.1.5 - 2026-12-12

Operation-bound decisions - an integration requirement of Gleitzeit 0.6.0 under the 0.1.x feature
freeze (criteria GW-C1 to GW-C8; design: docs/decision-context-0.1.5.md). Specification:
[docs/decision-hash.md](docs/decision-hash.md).

- **Context and nonce.** `check`, `decide_for`, `POST /v1/decisions` and both clients' `decide` take an
  optional `context` (a JSON object) and `nonce` (base64url, 22-64 characters). Every outcome echoes
  them in canonical form - allowed, denied, unauthenticated, unavailable, and the requester refusals.
  They are never evaluated, and Grundwerk neither stores nor logs them. The context inside a decision
  is an immutable snapshot (read-only mappings and tuples, sharing nothing with the caller's objects);
  `to_dict()` and the client's `received` return plain copies. The `Decision` object itself stays a
  mutable dataclass - its fields can be reassigned (a changed decision no longer verifies); full
  immutability is deferred. Single use of a nonce is the caller's duty.
- **Decision hash v4** (`grundwerk:decision:v4:sha256:...`) for every new decision, with `context` and
  `nonce` always present (`null` when not given). Its bounds - 4096 canonical bytes, depth 4 (objects
  and arrays), 32 keys per object and 64 in all, keys `[a-z0-9_.-]{1,64}`, 32 array elements, strings
  of 512 code points without U+0000-U+001F, U+007F, U+0080-U+009F, integers within +-(2^53-1), no
  floats - are part of v4 and frozen with its tag. v2 and v3 verify unchanged.
- **Changed default:** `hashing.decision_hash(body)` and `decision_canonical(body)` now compute v4;
  pass `"v3"` for a v3 hash. Verification is unaffected (it reads the version from the hash).
- **Invalid context or nonce is an error** (`ValueError`, HTTP 400/422) before any transaction - never
  a decision.
- **`/v1/decisions`** bounds the request before parsing (size while reading; bracket nesting by a single
  pass, linear in the body's length for any bytes), parses strictly (duplicate keys, NaN, numbers beyond
  a double refused) - all in a worker thread, off the event loop - and its errors name the rule, never
  a value or a field name of the request. A 503 carries the `unavailable` decision when
  there is one.
- **The clients** check that an answer has a decision's structure (required fields, types, one of the
  four outcomes) before using it - a hash alone does not make a decision - and accept a bound request's
  answer only with a valid v4 hash, the context canonically
  equal and the nonce identical - otherwise `Unavailable`; evidence attached to 401/403/503 errors is
  checked the same way (a placeholder `evidence rejected: ...` when it fails). A 422 to a bound request
  (a server before 0.1.5) is `Unavailable`. `Unavailable.decision` carries an attached decision.
- **Compatibility:** a client of 0.1.4 or earlier reads 0.1.5 decisions but cannot verify them (v4 is
  unknown to it); a 0.1.5 client's bound request to an older server is refused as `Unavailable`.
- Fixed v4 vectors (valid and invalid), computed without grundwerk and checked in Node.
- Unchanged: the store schema, policy, principal and descriptor digests, backups, identities.

## 0.1.4 - 2026-12-12

Identifier validation (a maintenance release under the 0.1.x feature freeze; auditor review of
2026-12-12, criteria I1, I4-I8). Machine identifiers have a strict ASCII syntax checked to their end;
human-readable names are Unicode. Nothing stored is renamed, normalized or rewritten.
[docs/identifiers.md](docs/identifiers.md)

- **Node identifiers (K1):** enrollment labels and descriptor values are checked to their end
  (`fullmatch`): `"gpu-a\n"` was accepted, since `$` with `match()` also matches before a final newline.
- **Policy domains (K2):** a domain registered from now on is `(?=.*[a-z0-9])[a-z0-9-]+` -
  `isalnum()` accepted letters and digits of every script (`café`, `gleitzеit` with a Cyrillic `е`,
  `app١`). A domain a store already holds still loads (`Policy.load`), with the same digest and
  decisions.
- **Names (K3):** group names and principal labels are stored in NFC and refuse the categories Cc, Cf
  (including the bidirectional controls and both zero-width joiners - a documented limitation), Cs,
  Co, Cn, Zl, Zp, and leading or trailing whitespace - on every path that creates a principal
  (including bootstrap, provisioning and enrollment) and in `rename_principal`. Length limits (100 for
  group names, 200 for labels) now hold in the Python API too, after normalization. A group whose
  name equals an existing one in NFC is refused, naming it - checked in the creating transaction, so
  concurrent equivalent names give one group.
- **`grundwerk doctor`** reports, read-only, what a store written before 0.1.4 holds that would be
  refused as new input: non-ASCII domains, node identifiers not plain to their end, names with refused
  characters or not in NFC, and NFC collisions of group names.
- The HTTP API counts name lengths as the core does, after normalization: its models bound the raw
  input at four times the limit, for request safety only (no character decomposes into more than
  four code points). A node's enrollment label is at most 128 characters in the core too.
- An application owning a domain registered before 0.1.4 that is not ASCII builds its policy with
  `Policy.load(...)`; `Policy(...)` and `from_dict` apply today's rule (docs/identifiers.md).
- A test parses the source and fails on `match()` with a `$`-anchored pattern and on `isalnum()`.
- Unchanged: decision hashes (v2 and v3) and their vectors, policy, principal and descriptor digests,
  the store schema, backups, authority and store identity.

## 0.1.3 - 2026-12-12

- **License: MIT** (was Apache-2.0). Releases up to and including 0.1.2 were published under
  Apache-2.0 and keep it; from 0.1.3 grundwerk is MIT, like Gleitzeit and Planspiel. Package metadata
  (`License-Expression: MIT`) and LICENSE changed accordingly; no code change.
- Third-party licenses unchanged: the test-only vendored `canonicalize` (tests/js) stays Apache-2.0
  with its license text and attribution.

## 0.1.2 - 2026-12-12 (Apache-2.0)

Decision hashes in RFC 8785 (JCS), so they can be reproduced in any language - the basis for keeping
decisions as evidence across systems (and, later, for signing them). Includes 0.1.1, which was tagged
but not uploaded to PyPI.

- New decisions get v3 hashes: `grundwerk:decision:v3:sha256:<hex>` over the RFC 8785 bytes, through
  the maintained `rfc8785` package (a new dependency: pure Python, no dependencies of its own).
- v2 hashes (`sha256:<hex>`, 0.1.0-0.1.1) still verify exactly as before; verification dispatches
  strictly on the version in the hash - an unknown version is not valid, never a fallback.
- Refused: NaN, infinities, integers beyond +-(2^53-1), invalid Unicode; a malformed decision is a
  False, never an exception.
- The client parses responses strictly: duplicate keys, NaN, Infinity and numbers overflowing a double
  (1e400) refused; a malformed success answer
  is `Unavailable`, a malformed refusal or error stays a refusal or error - never a decision.
- Fixed v3 vectors (UTF-16 key order outside the BMP, NFC/NFD, negative zero, exponent and safe-integer
  boundaries, invalid inputs) computed without grundwerk and checked against the RFC author's
  JavaScript implementation (vendored, tests only; CI runs it on every platform).
- `docs/decision-hash.md`: both versions, strict dispatch and parsing, compatibility, how to keep a
  decision (opaque bytes, never through an encoder that rounds numbers).

## 0.1.1 - 2026-12-12 (tagged, not uploaded to PyPI - contained in 0.1.2)

The decision hash as a documented contract, so an application can keep a decision as evidence and
verify it offline (`docs/decision-hash.md`). No change to how decisions are made or hashed - every
0.1.0 decision hash is the same in 0.1.1.

- `docs/decision-hash.md`: what the hash shows (content consistency, not who issued it), the exact
  calculation (canonical JSON, Unicode, numbers, timestamps), how to keep a decision so that it still
  verifies, and how the format evolves (a new tag, named in the hash).
- `grundwerk.hashing.decision_hash(body)` and `verify_decision(body)`; non-finite numbers refused.
- The client keeps the decision body as received (`Decision.received`), including fields a newer
  server added - `to_dict()` holds only the fields this version knows.
- Fixed test vectors computed without grundwerk (`tests/vectors/decision-hash-v2.json`), checked by
  grundwerk and by an independent implementation; live and client-received decisions verify.

## 0.1.0 - 2026-12-12

The first usable release: Grundwerk's identity authority and its distributed node registry, for
Gleitzeit. Linux (x86-64, ARM64) and macOS on Apple Silicon; Python 3.11+.

### Identity and authorization (`docs/identity.md`)

- Principals (`human`, `service`, `worker`, `node`), credentials (shown once, SHA-256 verifiers,
  finite expiry, permitted scope, revocation, rotation), groups (namespace-local, no nesting) and grants
  of roles on structured scopes (installation, namespace, node, resource - containment structural).
- Decisions (allowed / denied / unauthenticated / unavailable) from one consistent store state, naming
  the principal, matched grants, policy version and digest and `(authority, store, generation,
  revision)`, with a hash.
- Two policies, one engine: Grundwerk's infrastructure roles (`grundwerk.*`, in code) and application
  policies registered per domain (`gleitzeit.*`), bound by digest. Each administering role grants only
  its own domain's roles; changing another principal needs coverage of all its grants, group-derived
  ones included; the last usable infrastructure administrator is protected.
- A delegation ceiling: a credential carries its issuer's administering scopes and grantable roles -
  it never inherits privileges given to its principal later.
- `decide_for`: an application asks on behalf of a user, in one transaction, without learning anything
  about subjects it may not ask about.

### Storage, backup and recovery

- Grundwerk's own Redis - never Gleitzeit's (each application owns its database; neither holds the
  other's credentials). Every write atomic with its log entry and revision (WATCH, MULTI/EXEC); every
  key a commit writes type-checked first; opening a store never creates one.
- Managed Redis (`grundwerk --data-dir DIR init | serve`): a private child redis-server (0700,
  generated password, unix socket, no TCP, AOF `appendfsync always`, `noeviction`), one service per
  data directory.
- Schema versions and migrations: exclusive, resumable, a verified archive before any change.
- Archives: one format, 0600, atomic; verification at checksum, full (a real restore into a throwaway
  redis-server) or live level - a payload that fails full verification blocks a migration; only an
  environment that cannot verify fully falls back to the live comparison.
- Restore is atomic: payloads load into temporary keys first, and only a transaction of commands that
  cannot fail replaces the authority - a payload that does not load leaves it untouched.
- Recovery: a restored authority serves nothing until `recover` - every credential rotated by default,
  a 0600 handover file, a new generation, grants acknowledged as of the backup; crash-safe, resumable.

### The service, its API and client

- `grundwerk serve`: the HTTP API on a unix socket (0600, or 0660 for a client group), FastAPI with
  Pydantic request models (unknown fields refused); missing server dependencies stop the start with an
  installation hint instead of running without the API.
- `grundwerk provision`: administrator, the application's decider service and a migrated legacy token
  in one restartable two-phase handover.
- `grundwerk.client.Client` / `AsyncClient` (httpx2): unix socket or HTTPS only, fail closed, no
  automatic retries, rollback detection.
- `grundwerk doctor`, `backup`, `restore`, `recover`, `local-admin`, `migrate`, `export`.

### Nodes (`docs/nodes.md`)

- Enrollment with single-use, short-lived codes in a bundle (URL, code, CA); re-enrollment; typed
  resource descriptors without connection strings or secrets; node states (retired is final);
  two-phase credential rotation (the agent recovers from an expired pending rotation);
  permission-filtered discovery that never reveals sibling resources.
- Heartbeat sessions in an ephemeral key space outside the revision and backups: rising sequences,
  rate limits, freshness from receipt time; values typed, NaN and infinity refused.
- Two observation scopes: a native agent reports the host (psutil with `grundwerk[node]`, else
  `/proc`); a containerized one reports only its own cgroup limits - unknown when none are set, never
  the host's figures.
- `serve --listen`: a TLS listener for node agents with a certificate from a dedicated local CA
  (hostname verified, strict X.509; renewal keeps the CA), only node endpoints, request bodies limited
  while they are read, enrollment attempts limited.
- The node agent: `grundwerk node enroll | run | rotate`.

### Verified

- Every finding of three external reviews written as a test; the safety checks' tests fail with the
  check removed (consistency, migration guard, type check, cross-domain coverage, last administrator,
  atomic restore).
- Isolation in both directions (Docker, native and containerized profiles).
- End to end: a controller and two node agents in separate processes over real TLS.
- CI on Linux x86-64 (Python 3.11, 3.13), Linux ARM64 and macOS on Apple Silicon with a real Redis -
  a skipped test fails there.

### Dependencies

Core: redis, httpx2, pydantic. `[server]`: fastapi, uvicorn, cryptography. `[node]`: psutil.
redis-server is the one runtime dependency outside Python; Docker and Podman are optional.
