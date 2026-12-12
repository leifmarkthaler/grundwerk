# Identities and access - the identity core

An **authority** holds principals, credentials, groups and grants, and decides whether a
credential may act with a role on a scope. Stored in **Grundwerk's own Redis** (`grundwerk[redis]`) -
never Gleitzeit's: each application owns its database, and they reach each other only through
their APIs (decisions 0005, 0006).

```python
import redis
from grundwerk import Authority, Policy, RedisStore, Scope, ids

store = RedisStore(redis.Redis.from_url("redis://grundwerk-redis:6379/0"), ids.new_id("authority"))
policy = Policy(domain="app", administers={"app.admin": {"app.admin", "app.runner"}},
                bootstrap_role="app.admin", version="app-roles/1")
auth = Authority(store, policy)                              # the application policy is registered at bootstrap
admin_id, admin = auth.bootstrap("Leif")                     # grundwerk.admin + app.admin; token shown once

alice = auth.create_principal(admin, "human", "Alice", namespace="research")
_, alice_token = auth.issue_credential(admin, alice)
auth.grant(admin, alice, "app.runner", Scope(namespace="research"))

d = auth.check(alice_token, Scope(namespace="research", kind="pool", id="gpu"), {"app.runner"})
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

## Domains: Grundwerk's roles and the applications'

Every role belongs to a domain - its prefix: `grundwerk.admin`, `gleitzeit.runner`. Grundwerk's own
policy is code: `grundwerk.admin` administers the infrastructure roles, among them one decider role per
registered application (`grundwerk.decide.<domain>`). Each application registers its own policy for
its domain - at bootstrap, or later with `register_domain`, which in the same transaction makes the
named principal that domain's first administrator (with a new credential carrying that domain's roles
- no existing credential gains a new domain's roles). Registered policies are bound by digest;
changing one is a migration. Without an application policy, an authority is infrastructure-only.

- An administering role grants only its own domain's roles: a Gleitzeit administrator is not a
  Grundwerk administrator, and the reverse. Principals, groups and credentials belong to no domain -
  any domain's administrator manages them in its scope - but changing another principal, revoking its
  credentials or removing it from a group requires being able to grant **every** grant it holds
  (directly or through groups): an application's administrator cannot disable, rename or strip an
  infrastructure administrator.
- The last usable infrastructure administrator cannot be removed by accident - disabling it, revoking
  its last credential, its grant or its group membership is refused; revoking one's own last credential
  needs `even_if_last=True`. If none is left anyway: `grundwerk local-admin PRINCIPAL --handover FILE`,
  authenticated by access to the store.
- Export, log, new generation, migration and domain registration are infrastructure operations
  (`grundwerk.admin`).

## Decisions

`check(credential, scope, any_of_roles)` - the roles of one domain - is **allowed** only if a grant of the principal or one of
its groups has one of the roles and a scope containing the requested one, and the credential's
permitted scope contains it too. Otherwise **denied**; **unauthenticated** for an unknown, wrong,
expired or revoked credential or a disabled principal; **unavailable** when the store fails - never
allowed then. There is no verdict cache.

A credential never carries more than its issuer could give: at issue it records the issuer's
administering scopes and grantable roles (narrowed to the credential's scope) as its ceiling, and a
grant counts through that credential only within it - for checks and administration alike. A
namespace administrator who issued Bob's credential cannot use it with privileges an installation
administrator gives Bob later; Bob gets a new credential for those.

An application's service asks with `decide_for(requester, credential, scope, roles)`: in one
transaction the requester must hold `grundwerk.decide.<domain>` for the roles' domain on a containing
scope - a requester without it is refused and learns nothing that depends on the subject's credential.

A decision is evidence: the principal `(authority_id, id, kind)`, the matched grants and roles, the
domain and its policy's version and digest, the requester (for `decide_for`), and the state it used - `(authority_id, store_id, generation,
revision)` - with a hash over all of it ([the decision hash](decision-hash.md): how to keep a decision
and verify it offline; it shows content consistency, not who issued it). Since 0.1.5 a caller can bind a
decision to one operation: `check(..., context=, nonce=)` and `decide_for(..., context=, nonce=)` echo a
small JSON `context` and a `nonce` in the decision, under its hash (v4). They are never evaluated -
the outcome is the same without them - and Grundwerk neither stores nor logs them; using a nonce only
once is the caller's duty (rules and semantics: [the decision hash](decision-hash.md#v4---operation-bound-decisions-015)). Credential, principal, memberships and grants are read in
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

## Running it: managed or external Redis

- **Managed** (`grundwerk --data-dir DIR init`, then `serve`): Grundwerk runs its own `redis-server`
  as a child - DIR is 0700, the Redis password generated (0600), a unix socket and no TCP port,
  `appendonly yes`, `appendfsync always`, `noeviction`, a memory limit. `authority.json` records which
  authority lives there; a start whose Redis lacks it (or holds another) fails - nothing is ever
  re-initialized, deleted or overwritten because a start failed. One service per data directory (an
  exclusive lock); `instance.json` names the running instance (id, pid, start time). Commands given
  `--data-dir` use the running service's Redis, or start it for themselves under the lock.
  `redis-server` on the PATH is the one runtime dependency outside Python.
- **External** (`--redis URL`): an operator-run Redis, Grundwerk's alone (its own instance or ACL
  user); `doctor` shows what it can see of the persistence settings.

## Backups, restore, recovery, migrations

- **Archives** (`grundwerk backup --output FILE.tar.gz`) - the one Grundwerk backup format, for both
  modes: a manifest (authority, store, generation, revision, schema, policy and digest, the source
  Redis version and the oldest it restores into, member checksums) and the per-authority payload;
  0600, created under a temporary name and renamed. Store archives as protected as the identity store:
  they contain credential verifiers and the whole identity state.
- **Verification** names its level: `checksum` (members and digests), `full` (`--full`: a real restore
  into a throwaway `redis-server` and the authority opened there - needs a `redis-server` at least as
  new as the source), `live` (the archive compared key by key with a held store - used by migrations
  when full is not possible).
- **Restore** (`grundwerk restore --input FILE`) writes the keys and a `recovery_required` mark in one
  transaction. A restored authority serves nothing - every decision unavailable, every write refused -
  until **recovery** (`grundwerk recover --handover FILE --acknowledge-grants-as-of-backup`):
  authenticated by access to the store itself (no token: the backup may hold tokens revoked since),
  it revokes **every credential** of the restored store, issues replacement credentials (the bootstrap
  administrator's by default, `--reissue ID` for others) into a 0600 handover file, sets a new
  generation, and logs it with the backup's revision. Crash-safe and resumable (the handover file is
  written before the credentials exist and reused by a rerun). Grants and memberships come back as of
  the backup - acknowledged, not reconciled. `--keep-credentials` skips the rotation: an explicit,
  logged exception for a controlled move.
- **Schema versions and migrations** (`grundwerk migrate --backup FILE.tar.gz`): other schemas are
  refused on open; a migration holds the store (other writes refused, decisions continue), takes an
  archive and verifies it (full, else live), then runs its steps one transaction each - resumable.
- **`grundwerk doctor`**: data directory permissions, Redis reachability and persistence settings,
  AOF status, schema, migration and recovery state, the last backup's age, and (since 0.1.4) the
  compatibility scan: identifiers and names stored before 0.1.4 that would be refused as new input
  ([identifiers and names](identifiers.md)). Reads only; exit 0 / 1 / 2.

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
- **A restore brings back what was revoked since the backup** - that is why a restored authority
  serves nothing until recovery has rotated every credential. Grants revoked after the backup are back
  and must be revoked again; recovery requires acknowledging that. A consumer can also detect a
  rollback: remember the highest revision seen per (store_id, generation) and refuse a decision with a
  lower one.
- A hash identifies a version of a record - not who wrote it, nor that it is current.

## Deployment profiles - each application owns its database

| Profile | Isolation | How |
|---|---|---|
| Local development | by construction: one OS user, nothing handed over | `grundwerk serve --data-dir DIR` - the API socket in DIR, 0600 |
| Native isolated | the operating system: separate OS users | Grundwerk as its own user (its data directory 0700); `serve --api-socket /run/grundwerk/api.sock --api-group grundwerk-clients` - the socket 0660 for that group, Gleitzeit's user in it. **Grundwerk's user must be a member of the group too** (a non-root user can only give files to its own groups). |
| Containerized | users, networks, volumes | `docker/compose.isolation.yml`: Grundwerk with its Redis inside its container and no network at all; Gleitzeit's Redis on Gleitzeit's private network; only the API socket shared, on a volume of its own |

Tested in Docker (`GRUNDWERK_ISOLATION=1 pytest tests/test_isolation.py`; the image build needs the
network, so these tests are not part of the offline suite): Gleitzeit's user or container cannot list
Grundwerk's data, read its Redis password, connect to its Redis (socket refused, no TCP port, not even
resolvable), and Grundwerk's cannot reach Gleitzeit's Redis or files - while decisions over the API
work, keep working with Gleitzeit's Redis stopped, and fail closed (`Unavailable`) with Grundwerk
stopped. The same OS user for both (local development) is a boundary by construction only.

## Provisioning for an application

`grundwerk provision --handover FILE --policy app.json [--legacy-token-file F] [--owner ID]` - an
application's first start (Gleitzeit runs it for a local Grundwerk), atomic and restartable:

- the human administrator (`grundwerk.admin` and the application's bootstrap role), the application's
  service principal (only `grundwerk.decide.<domain>`), and - with `--legacy-token-file` - the
  application's old shared token, imported as a **deprecated** credential of its own service
  principal with the application capability it had and no `grundwerk.*` role (old clients keep
  working, gaining nothing; revoke it once they are reconfigured);
- every id and secret is written to the handover file (exclusively, 0600, fsynced) before anything
  exists in the store, then one transaction creates it all. A rerun with the same file completes a
  crashed provisioning; no other file can initialize the authority again. The provisioner stores the
  tokens and deletes the file. Lost after the commit: `grundwerk local-admin`.
- `--owner` writes `owner.json` (which installation provisioned this Grundwerk) beside
  `instance.json` (the running instance: id, pid, start time) - a provisioner stops only an instance
  it provisioned, after checking the running process is that instance.

## The API

`grundwerk serve` (with `grundwerk[server]`) offers the authority over HTTP on `DIR/api.sock` (a
unix socket, 0600) - every endpoint one `Authority` method, the same checks as the library and the
command line. The caller authenticates with its own credential (`Authorization: Bearer`); a
credential being judged travels only in a request body; neither appears in a URL or a log (access
logging is off).

- `POST /v1/decisions` - `decide_for`: an application's service asks about a user's credential, with an
  optional `context` and `nonce` (0.1.5). 200 with the decision (also when the user is unauthenticated -
  that is an answer); 403 for a requester without `grundwerk.decide.<domain>`, with nothing about the
  user; 400/422 for an invalid request (size and nesting bounded before parsing, strict JSON; the error
  names the rule, never a value); 503 with the `unavailable` decision when there is one.
- `POST /v1/whoami` - for decider services: whose credential is this.
- User management: `GET/POST /v1/principals`, `GET/PATCH /v1/principals/{id}`, `POST/DELETE
  /v1/credentials`, `GET/POST /v1/groups`, `POST/DELETE /v1/groups/{id}/members`, `GET/POST/DELETE
  /v1/grants`, `POST /v1/domains` - listings filtered to what the caller administers (and itself).
- `GET /v1/authority`, `GET /v1/export`, `GET /v1/log`, `POST /v1/generation`, `GET /v1/health` (only
  `{"status": "ok"}`).

401 unauthenticated, 403 refused (with the decision about the caller), 400 invalid, 409 conflict, 503
unavailable, migrating or awaiting recovery.

## The client

`grundwerk.client.Client` and `AsyncClient` (httpx2) - what an application uses:

```python
from grundwerk.client import Client
with Client(socket=".../api.sock", token=service_token) as gw:          # or url="https://...", verify=ca_file
    d = gw.decide(user_token, Scope(namespace="research"), {"gleitzeit.runner"})
    bound = gw.decide(user_token, Scope(namespace="research"), {"gleitzeit.runner"},
                      context={"action": "task.attempt", "run": run_id, "attempt": 2},
                      nonce=secrets.token_urlsafe(16))
```

A bound request (`context` and/or `nonce`) is checked before it is sent, and its answer accepted only
as the bound decision asked for: a valid v4 hash, the context canonically equal, the nonce identical -
otherwise `Unavailable` (also when the server is older than 0.1.5). Decisions attached to errors are
checked the same way; one that fails is replaced by a placeholder (`evidence rejected: ...`).

What the client checks in an answer (0.1.6, 0.1.7; malformed is always `Unavailable`, never another
exception, and never reaches the client's state):

- **Every answer is bounded** before it is parsed: at most `max_response_bytes` (16 MiB by default,
  `Client(..., max_response_bytes=...)`) are read - reading stops once over it - and it is nested at
  most 32 deep, checked by a linear scan before any JSON parser runs (a depth error from the parser is
  caught as well). A body that cannot be read - over the size, too deep, invalid JSON - is
  `Unavailable` **whatever the status** (also 401, 403, 400, 404, 409, 422): the status alone is never
  taken as a refusal, a conflict or a "not found". A body that was read keeps its status's mapping - an
  error without a body or without a decision as before, a decision that contradicts its status as the
  placeholder (below). Real answers are far inside both limits; `export` and `log` of a large
  authority are the largest. The node agent applies the same rule (`AgentError`): it reads every
  answer - the 401 that ends a pending rotation included - before acting on it.

- **Decisions** - their structure, including the nested objects when present: `store` with
  `authority_id`, `store_id`, `generation` (strings) and `revision` (an integer - never a boolean, never
  converted); `principal` with `authority_id`, `id`, `kind`; `requester` with such a `principal` and
  `matched_grants` (a list of strings, possibly empty). Fields a newer server adds are allowed, at every
  level.
- **What each outcome carries** (0.1.7) - what every server since 0.1.0 emits, required for every hash
  version:

  | Outcome | Must carry |
  |---|---|
  | `allowed` | `principal`, `store`, non-empty `matched_grants` and `matched_roles` |
  | `denied` | `principal`, `store` |
  | `unauthenticated` | `store`; **no** `principal` |
  | `unavailable` | nothing (a local `check` whose store failed has no store identity) |

  Three published hash examples break these rules (an `allowed` one without principal or store, two
  `unauthenticated` ones without a store identity): they still verify - hashing is unchanged - but the
  client refuses them; no server has emitted such decisions. A 200 answer with the outcome
  `unavailable` (the server sends that as a 503) is accepted: it allows nothing.
- **Evidence agrees with its status** (0.1.7): a decision attached to a 401 must be `unauthenticated`,
  to a 403 `denied`, to a 503 `unavailable` - as the server attaches them, also for requester refusals
  (401 for a requester that does not authenticate, 403 for one without the decider role). Otherwise
  it is the placeholder; the exception keeps its type. Errors without a decision (a missing
  credential, an invalid enrollment code, a store failure) carry none.
- **`whoami`** - it identifies someone, so fully: `null`, or a principal record with every key present -
  `id`, `kind`, `label`, `status` (strings), `namespace` (a string or `null`; a missing one is not an
  unscoped identity), `created_at` (a number); `authority_id` optional (0.1.x servers do not send it).
- **`authority()`** - the authority's identity (as `store` above) and the caller's `principal`, fully;
  `policies` as an object.
- **Administrative answers** (`principals`, `principal`, `groups`, `grants`, `nodes`, `node`, `resources`,
  `log`, `export`, `health`, `issue_credential`, `change_*`, `create_enrollment`, `register_domain`) are
  passed back to you as the server sent them: only their outer type (an object or a list) is checked,
  **not field by field**. The ids the client returns itself (`create_principal`, `create_group`,
  `grant`, `new_generation`) must be strings.

A unix socket locally, HTTPS remotely (plain `http://` refused; `verify` = the system trust store, a CA
file or an SSL context - tested with an internal CA: trusted works, unknown is refused). Errors fail
closed: 401/403 `NotAuthorized` (the decision about the caller), 503 and every connection failure
`Unavailable`, 400 `ValueError`, 409 `Conflict`; no automatic retries. The client remembers the highest
revision per (store, generation) and raises `RollbackDetected` for a decision from an older state -
only from validated decisions: a rejected answer leaves what it remembers unchanged.

## Command line

`grundwerk init | serve | bootstrap | check | export | new-generation | backup | restore | recover |
migrate | doctor` - `--data-dir` (managed) or `--redis` (external); tokens from `GRUNDWERK_TOKEN`,
never from arguments.
