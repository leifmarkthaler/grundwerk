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

Milestone B (node registry over HTTPS, `grundwerk[node]`) follows.
