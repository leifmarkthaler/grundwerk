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

Next: schema versions and migrations, durability and isolation tests (two Redis services), then the
Grundwerk server - the identity API Gleitzeit calls - and the node registry.
