# Changelog

## 0.1.0 - unreleased (identity core + distributed node registry; decisions 0002, 0003)

Milestone A - the identity core (`docs/identity.md`):

- An authority's principals (`human`, `service`, `worker`), credentials (shown once, SHA-256
  verifiers, expiry, permitted scope, revocation, rotation), groups (namespace-local names, no
  nesting) and grants of opaque roles on structured scopes (installation, namespace, node,
  resources in either - containment structural).
- `check(credential, scope, any_of_roles)`: allowed / denied / unauthenticated / unavailable, from one
  consistent store state; the decision names the principal, matched grants and roles, the policy
  version and `(authority_id, store_id, generation, revision)`, with a hash.
- Administration with one ceiling rule for grants, memberships, credentials and principal status;
  every change atomic with its log entry and revision.
- Stores: SQLite (standard library; consistent `backup`) and Redis (`grundwerk[redis]`; one hash slot
  per authority, WATCH-validated reads and writes) - the same tests on both.
- `new_generation` after a restore; entity hashes of principals; an export without secrets.
- `grundwerk` command line for a SQLite authority.

Hardening after review (ChatGPT, of 78c974b - every finding written as a test that failed first):

- **Delegation ceiling** (P0): a credential records its issuer's administering scopes and grantable
  roles; grants count only within it - a credential no longer inherits privileges given to its
  principal after issue.
- **Atomic initialization** of a Redis store (one script) and of a SQLite store (one write-locked
  transaction; setup of a new file retried when contended) - never two identities, never another
  authority accepted (P0, P1).
- **The policy is immutable and bound** to the store by its digest; decisions and log entries carry
  it; the command line uses the store's policy (P1).
- Expiry must be finite and above 0 - `expires_in=0` created a credential that never expired (P1).
- Scopes and ids reject trailing newlines (`fullmatch`) (P2).
- Redis failure model documented and tested: an error inside EXEC is reported, not ignored.

Redis-first (decisions 0005-0007):

- **SQLite removed**: Grundwerk's authoritative store is its own Redis (never Gleitzeit's - each
  application owns its database). The command line takes `--redis` / `--authority`; `backup` is gone
  (Redis backups, then `new-generation`).
- **Reading needs a reader**: `export(actor)` and `log(actor)` for installation administrators;
  `entity_hash(actor, principal)` for the principal or an administrator of its home.
- **Known damage refused before writing**: every key a commit writes is type-checked inside the
  WATCH; a lost EXEC reply is reported as unavailable and documented as ambiguous.
- Delegation tested along every path: later grants, later group membership, re-activation;
  credentials from installation administrators follow later grants (intended).

Schema versions and migrations (A2, docs/design/server-draft.md 4 and 8.5):

- A store records its schema; other schemas are refused when it is opened (newer: upgrade; older:
  migrate). New stores start at the current schema.
- `Authority.migrate` / `grundwerk migrate --backup FILE`: exclusive (other writes refused, decisions
  continue), a verified backup before any change, one transaction per step with schema version and
  progress, resumable after an interruption (tested by failing a step; the exclusive-mode test fails
  with the guard removed).
- Logical backup of one authority (`backup_to`, `verify_backup`, `restore_from`; `grundwerk backup`,
  `restore`): consistent, 0600, digest-checked, verified key by key, works on any Redis.

Persistence, lifecycle, backup and recovery (A3, decision 0010):

- **Managed Redis**: `grundwerk --data-dir DIR init` / `serve` - Grundwerk's own redis-server as a
  child, private (0700, generated password, unix socket, no TCP), AOF with `appendfsync always`,
  `noeviction`. One service per data directory (lock); `instance.json`; commands use the running
  service or start Redis themselves. Opening never creates: a lost dataset fails the start.
- **Archives**: one format (manifest + per-authority payload), 0600, atomic; verification levels
  checksum / full (real restore into a throwaway redis-server) / live; explicit Redis version
  compatibility (a newer source refused by an older server - tested).
- **Restore and recovery**: a restored authority serves nothing until `recover` - local trust, every
  credential rotated by default, a 0600 handover file, a new generation, grants acknowledged as of the
  backup; crash-safe and resumable; `--keep-credentials` the logged exception. Tested with a credential
  and a grant revoked after the backup.
- Migrations take an archive (full, else live verification). `grundwerk doctor`.
- Core dependencies: redis, httpx, pydantic; `[server]`: fastapi, uvicorn.

Two policies, one engine (A4 part 1, decision 0011):

- Roles carry their domain (`grundwerk.*`, `gleitzeit.*`); Grundwerk's infrastructure policy is code
  (`grundwerk.admin`, `grundwerk.decide.<domain>`); application policies registered per domain, bound
  by digest - several per authority. Bootstrap without one: an infrastructure-only authority (the
  generic default policy is gone). Schema 1 changed in place (nothing released).
- Each administering role grants only its own domain's roles; changing another principal, revoking
  its credentials or removing it from a group needs coverage of all its grants, group-derived ones
  included; the last usable infrastructure administrator is protected (explicit self-revocation and
  `grundwerk local-admin` stay).
- `register_domain` establishes the new domain's first administrator atomically; `decide_for` asks on
  behalf of an application in one transaction, refusing a requester without `grundwerk.decide.<domain>`
  without revealing anything about the subject.
- Infrastructure operations (export, log, new generation, migration, registration) need
  `grundwerk.admin`. Tested: cross-domain escalation, removal through groups, ceilings after later
  grants, a second domain, last-administrator protection, oracle isolation (both protections'
  tests fail with the protection removed).

The HTTP API (A4 part 2):

- `grundwerk serve` offers the API on `DIR/api.sock` (0600; with `grundwerk[server]`): decisions for
  application services (`decide_for`, no oracle), `whoami` for deciders, user management with
  permission-filtered listing (principals, groups, grants, credential metadata), domain registration,
  export, log, generation, health. Pydantic request models (unknown fields refused); every endpoint
  one Authority method.
- httpx2 replaces httpx (decision 0009 amended): Starlette and FastAPI deprecate httpx in their test
  client; same API, unix sockets work, the OS certificate store for internal CAs.

Provisioning (A5, server-draft.md 8.1.3 and 8.4):

- `grundwerk provision`: administrator, the application's decider service and the migrated legacy
  token in one transaction, after a 0600 handover file holds every id and secret - restartable at each
  point (tested with a crash between the phases), refusing to initialize an authority twice.
- Legacy tokens (an application's old shared token) authenticate by their whole hash, as a deprecated
  service credential with the application's bootstrap role only - never `grundwerk.*`.
- `owner.json` for lifecycle ownership.

The client (A6):

- `grundwerk.client.Client` / `AsyncClient` on httpx2: every API endpoint; unix socket or HTTPS (plain
  http refused; internal CAs via a CA file); errors fail closed; no automatic retries; rollback
  detection (a decision from an older revision of the same generation raises `RollbackDetected`).
  Tested against the real API, including TLS with a temporary CA.

Isolation (A7, decision 0006):

- `serve --api-socket PATH --api-group GROUP`: the API socket outside the data directory, 0660 for a
  group (clients as other OS users); a clear error when Grundwerk's user is not in that group (found
  by the native-profile test: the service died on chown).
- `docker/`: an image (`.dockerignore` keeps the private working spaces out), the native-profile script
  and `compose.isolation.yml`; `tests/test_isolation.py` (GRUNDWERK_ISOLATION=1) proves both
  directions for the native and the containerized profile, and fail-closed behaviour.

Milestone B - the node registry (decision 0012; `docs/nodes.md`):

- Nodes as principals of kind `node`; enrollment codes (single-use under concurrency, refused alike),
  re-enrollment, typed descriptors without connection strings, node states (retired is final),
  two-phase rotation, permission-filtered discovery that never reveals sibling resources; new
  infrastructure roles `grundwerk.node`, `.node.enroll`, `.node.manage`, `grundwerk.discover`.
- Heartbeat sessions in an ephemeral key space - rising sequences, superseded and expired sessions
  rejected, rate-limited, freshness from receipt time, authoritative status first; never touching the
  revision (decisions do not retry under heartbeat load - tested).
- `serve --listen`: a TLS listener for node agents with a certificate from a dedicated local CA
  (hostname verified; renewal keeps the CA), only node endpoints, request-size and enrollment limits.
- The node agent: `grundwerk node enroll | run | rotate`, enrollment bundles
  (`grundwerk node-enrollment`); client methods for nodes and discovery.
- Recovery invalidates enrollment codes and inventories nodes for re-enrollment.
- Two observation scopes (decision 0015): heartbeats name `host` or `container`; a containerized agent
  reports its cgroup limits, not the host's memory; host facts via psutil (`grundwerk[node]`, Linux
  and macOS) with /proc as fallback.
- `cryptography` joins the `[server]` extra (the local CA).
- Tested end to end: a controller and two node agents in separate processes over real TLS.

Next (server-draft.md 8.7): A4 server API and the two policies
(`grundwerk.*` infrastructure roles, Pydantic models), A5 atomic provisioning and legacy migration,
A6 HTTPX client, A7 isolation tests, then the node registry.
