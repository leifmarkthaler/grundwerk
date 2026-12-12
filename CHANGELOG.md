# Changelog

## 0.1.1 - 2026-12-12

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
