# Identities and access - the identity core

An **authority** holds principals, credentials, groups and grants, and decides whether a
credential may act with a role on a scope. Stored in **Grundwerk's own Redis** (`grundwerk[redis]`) -
never Gleitzeit's: each application owns its database, and they reach each other only through
their APIs (decisions 0005, 0006).

```python
import redis
from grundwerk import Authority, Policy, RedisStore, Scope, ids

store = RedisStore(redis.Redis.from_url("redis://grundwerk-redis:6379/0"), ids.new_id("authority"))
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
| Credential | a token `gw.<credential id>.<secret>`, shown once; stored as a SHA-256 verifier. Optional expiry (finite, above 0); a permitted scope that can be narrower than the principal's grants; a **delegation ceiling** fixed at issue; revoked independently. Rotation: issue a new one, revoke the old - the principal stays |
| Group | members of any kind, several memberships per principal, a name unique within its namespace. Membership alone grants nothing |
| Grant | a role (an opaque name - the application defines what it permits) on a scope, to a principal or a group |
| Scope | the installation; a namespace; a resource in a namespace (`kind`, `id`); a node; a resource on a node. Containment is structural: `ns-a` does not contain `ns-ab`, namespaces and nodes never contain each other |

## Decisions

`check(credential, scope, any_of_roles)` is **allowed** only if a grant of the principal or one of
its groups has one of the roles and a scope containing the requested one, and the credential's
permitted scope contains it too. Otherwise **denied**; **unauthenticated** for an unknown, wrong,
expired or revoked credential or a disabled principal; **unavailable** when the store fails - never
allowed then. There is no verdict cache.

A credential never carries more than its issuer could give: at issue it records the issuer's
administering scopes and grantable roles (narrowed to the credential's scope) as its ceiling, and a
grant counts through that credential only within it - for checks and administration alike. A
namespace administrator who issued Bob's credential cannot use it with privileges an installation
administrator gives Bob later; Bob gets a new credential for those.

A decision is evidence: the principal `(authority_id, id, kind)`, the matched grants and roles, the
application's policy version and digest, and the state it used - `(authority_id, store_id, generation,
revision)` - with a hash over all of it. Credential, principal, memberships and grants are read in
one consistent transaction: a decision never mixes two states (tested under concurrent changes,
and shown to fail when the consistency check is removed).

Reading the administrative state is also a decision: `export` and `log` are for installation
administrators; a principal's entity hash for the principal itself or an administrator of its home.

## Administration

Every change - principals, credentials, groups, memberships, grants - is a decision plus a ceiling,
inside one write transaction with its log entry and the revision increment: the actor needs an
administering role (the application's `Policy.administers`) on a scope that contains the target,
and the effect must not exceed what that role may grant. This applies equally to adding a member
(a group's grants pass to the member), issuing a credential (it acts as its principal) and
re-enabling a principal (its grants return). A refused change leaves no trace but the refusal.

## The policy

The application's `Policy` (which roles administer, and what each may grant) is immutable and bound
to the store at bootstrap by its digest. An authority refuses to open the store under another policy,
and the command line always uses the store's own - changing what roles may grant is a deliberate
migration, never a silent widening.

## Backups and migrations

- **Backup of one authority** (`RedisStore.backup_to`, `grundwerk backup FILE`): every key, read in
  one consistent state, into a new 0600 file with a SHA-256 over its content, verified key by key
  against the store. It works on any Redis, also one Grundwerk does not run. The payloads are Redis
  DUMP format: restore into the same or a newer Redis. `grundwerk restore FILE` refuses to overwrite
  an existing authority unless `--replace`; afterwards `new-generation` before it serves.
- **Schema versions**: a store records its schema; Grundwerk refuses a newer one ("upgrade Grundwerk")
  and an older one ("run grundwerk migrate").
- **Migrations** (`grundwerk migrate --backup FILE`, installation administrators): the store is held
  first - every other write refuses until the migration has finished, decisions continue - then a
  backup is taken and verified, then the steps run, one transaction each, the schema version and the
  progress written with each step. An interrupted migration keeps the store held and resumes where
  it stopped (no second backup). Every step is tested on a store of the version before it.

## What is not guaranteed

- **Check and use are not one transaction.** An application acts after the decision; a revocation
  in between takes effect from the next check. Re-check immediately before sensitive commits and
  record the decision's revision.
- **Whoever can write the store is all-powerful** - Grundwerk's Redis is infrastructure, not users'
  to reach, and no other application's. The log is a record, not a signature.
- **Redis has no rollback.** MULTI/EXEC is atomic against concurrent clients, but a command that fails
  inside it does not undo the others. Every key a commit writes is type-checked first, inside the
  WATCH, so a key damaged by something else stops the commit before anything is written (tested; with
  the check removed the same test shows a half-applied grant). A failure inside EXEC regardless is
  reported as unavailable, never ignored. Keep an authority's keys (`{gw:<authority>}:*`) to
  Grundwerk alone.
- **A lost reply is ambiguous.** If the connection drops after a commit was sent, the operation is
  reported unavailable but may have been applied (tested). Re-read before retrying an operation that
  is not idempotent (creating a group or a principal).
- **Durability is Redis's.** Run Grundwerk's Redis with `appendonly yes`, `appendfsync everysec` (up
  to about a second of acknowledged writes can be lost on a crash - a revocation included; use
  `always` where that matters), `maxmemory-policy noeviction`, a persistent volume, and its own memory
  limit. Authority keys never expire.
- **Rollback is invisible to a revision alone.** Back up with Redis (an RDB snapshot or the AOF), and
  after restoring call `new_generation` before the authority serves (tested). A consumer can detect
  a missed one: remember the highest revision seen per (store_id, generation) and refuse a decision
  with a lower one.
- A hash identifies a version of a record - not who wrote it, nor that it is current.

## Command line

`grundwerk init | bootstrap | check | export | new-generation` against Grundwerk's Redis
(`--redis` or `GRUNDWERK_REDIS`; `--authority` or `GRUNDWERK_AUTHORITY` when it holds several;
tokens from `GRUNDWERK_TOKEN`, never from arguments).
