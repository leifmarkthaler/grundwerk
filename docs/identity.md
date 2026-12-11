# Identities and access - the identity core

An **authority** holds principals, credentials, groups and grants, and decides whether a
credential may act with a role on a scope. Stored in SQLite (standalone, standard library) or
Redis (`grundwerk[redis]`, shared - e.g. Gleitzeit's instance). No service runs for it.

```python
from grundwerk import Authority, Policy, Scope, SqliteStore, ids

store = SqliteStore("identity.db", ids.new_id("authority"))
policy = Policy(administers={"admin": {"admin", "runner"}}, bootstrap_role="admin", version="app-roles/1")
auth = Authority(store, policy)
admin_id, admin = auth.bootstrap("Leif")                     # once; the token is shown only here

alice = auth.create_principal(admin, "human", "Alice", namespace="research")
_, alice_token = auth.issue_credential(admin, alice)
auth.grant(admin, alice, "runner", Scope(namespace="research"))

d = auth.check(alice_token, Scope(namespace="research", kind="pool", id="gpu"), {"runner"})
d.allowed, d.principal, d.matched_grants, d.store, d.decision_hash
```

## The model

| Record | What it is |
|---|---|
| Principal | `human`, `service` or `worker`; an opaque immutable id (`hum_…`, `svc_…`, `wkr_…`), a label, a status, an optional owning namespace. Renaming changes the label, never the id. Runs are not principals - an application derives them |
| Credential | a token `gw.<credential id>.<secret>`, shown once; stored as a SHA-256 verifier. Optional expiry; a permitted scope that can be narrower than the principal's grants; revoked independently. Rotation: issue a new one, revoke the old - the principal stays |
| Group | members of any kind, several memberships per principal, a name unique within its namespace. Membership alone grants nothing |
| Grant | a role (an opaque name - the application defines what it permits) on a scope, to a principal or a group |
| Scope | the installation; a namespace; a resource in a namespace (`kind`, `id`); a node; a resource on a node. Containment is structural: `ns-a` does not contain `ns-ab`, namespaces and nodes never contain each other |

## Decisions

`check(credential, scope, any_of_roles)` is **allowed** only if a grant of the principal or one of
its groups has one of the roles and a scope containing the requested one, and the credential's
permitted scope contains it too. Otherwise **denied**; **unauthenticated** for an unknown, wrong,
expired or revoked credential or a disabled principal; **unavailable** when the store fails - never
allowed then. There is no verdict cache.

A decision is evidence: the principal `(authority_id, id, kind)`, the matched grants and roles, the
application's policy version and the state it used - `(authority_id, store_id, generation,
revision)` - with a hash over all of it. Credential, principal, memberships and grants are read in
one consistent transaction: a decision never mixes two states (tested under concurrent changes,
and shown to fail when the consistency check is removed).

## Administration

Every change - principals, credentials, groups, memberships, grants - is a decision plus a ceiling,
inside one write transaction with its log entry and the revision increment: the actor needs an
administering role (the application's `Policy.administers`) on a scope that contains the target,
and the effect must not exceed what that role may grant. This applies equally to adding a member
(a group's grants pass to the member), issuing a credential (it acts as its principal) and
re-enabling a principal (its grants return). A refused change leaves no trace but the refusal.

## What is not guaranteed

- **Check and use are not one transaction.** An application acts after the decision; a revocation
  in between takes effect from the next check. Re-check immediately before sensitive commits and
  record the decision's revision.
- **Whoever can write the store is all-powerful** - Redis or the SQLite file are infrastructure, not
  users' to reach. The log is a record, not a signature.
- **Rollback is invisible to a revision alone.** After restoring a backup call `new_generation`
  before the authority serves. Back up SQLite with `SqliteStore.backup` (or `grundwerk backup`): a
  copy of the database file can miss committed data held in the WAL file (tested).
- A hash identifies a version of a record - not who wrote it, nor that it is current.

## Command line

`grundwerk init | bootstrap | check | export | backup | new-generation` for a SQLite authority
(tokens from `GRUNDWERK_TOKEN`, never from arguments).
