"""An identity authority: principals, credentials, groups and grants, and the decisions
made from them.

    store = RedisStore(redis.Redis.from_url(url), authority_id)   # Grundwerk's own Redis
    auth = Authority(store, policy)                 # policy: which roles administer, and what
    admin_id, token = auth.bootstrap("Leif")        # once: the first principal, installation admin
    d = auth.check(token, Scope(namespace="research"), {"runner", "admin"})
    d.allowed, d.principal, d.matched_grants, d.store

Rules (docs/design/identity-worker-pools-review.md, distributed-resources-review.md):

- Default deny. A decision is allowed only by a grant - to the principal or one of its
  groups - whose role is one of the roles asked for and whose scope contains the scope
  asked for, within the credential's permitted scope. Group membership alone grants
  nothing.
- One consistent state per decision: credential, principal status, memberships and
  grants are read in one store transaction; the decision names that state
  (authority, store, generation, revision).
- Outcomes: allowed, denied, unauthenticated (unknown, wrong, expired or revoked
  credential, or a disabled principal), unavailable (the store failed) - never an
  allow on failure, no verdict cache.
- Administration is the same check plus a ceiling, inside the write transaction: the
  actor must hold an administering role on a scope containing the target, and the
  effect must not exceed what that role may grant - for grants, group membership
  (joining a group confers its grants), credentials and principal changes alike.
- Secrets: a token is shown once, at issue; the store keeps a SHA-256 verifier
  (tokens are 256-bit random, so a slow hash adds nothing). Tokens never enter the
  log, a decision or an export."""
import hashlib
import hmac
import math
import secrets
import time
from dataclasses import asdict, dataclass, field
from types import MappingProxyType
from typing import Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

from . import hashing, ids
from .scope import INSTALLATION, Scope
from .store import Conflict, Store, Txn, Unavailable

KINDS = ("human", "service", "worker")
TOKEN_PREFIX = "gw"


@dataclass(frozen=True)
class Policy:
    """Which roles administer, and which roles each of them may grant. Supplied by the
    application (Gleitzeit's role table); role names are opaque to Grundwerk.

        Policy(administers={"admin": {"admin", "runner", "viewer"}, "ns-admin": {"runner", "viewer"}},
               bootstrap_role="admin", version="gleitzeit-roles/1")

    Immutable (read-only mapping of frozensets) and bound to its store at bootstrap by its
    digest: an authority refuses to open a store under a different policy - changing what
    roles may grant is a deliberate migration, never a silent widening."""
    administers: Mapping[str, FrozenSet[str]]
    bootstrap_role: str
    version: str

    def __post_init__(self):
        frozen = MappingProxyType({str(r): frozenset(map(str, g)) for r, g in dict(self.administers).items()})
        object.__setattr__(self, "administers", frozen)
        if self.bootstrap_role not in self.administers:
            raise ValueError("bootstrap_role must be an administering role")

    def to_dict(self) -> Dict:
        return {"administers": {r: sorted(g) for r, g in sorted(self.administers.items())},
                "bootstrap_role": self.bootstrap_role, "version": self.version}

    @classmethod
    def from_dict(cls, d: Dict) -> "Policy":
        return cls(administers=d["administers"], bootstrap_role=d["bootstrap_role"], version=d["version"])

    @property
    def digest(self) -> str:
        return hashing.digest("grundwerk:policy:v1", self.to_dict())

    @property
    def roles(self) -> FrozenSet[str]:
        return frozenset(self.administers) | frozenset(r for g in self.administers.values() for r in g)


@dataclass
class Decision:
    outcome: str                                   # allowed | denied | unauthenticated | unavailable
    reason: str
    scope: Dict[str, str]
    roles_asked: List[str]
    principal: Optional[Dict[str, str]] = None     # {authority_id, id, kind}
    matched_grants: List[str] = field(default_factory=list)
    matched_roles: List[str] = field(default_factory=list)
    store: Optional[Dict] = None                   # {authority_id, store_id, generation, revision}
    policy_version: Optional[str] = None
    policy_digest: Optional[str] = None
    at: float = 0.0
    decision_hash: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.outcome == "allowed"

    def to_dict(self) -> Dict:
        return asdict(self)


class NotAuthorized(PermissionError):
    """An administrative operation refused - with the decision that refused it."""

    def __init__(self, decision: Decision):
        super().__init__(f"{decision.outcome}: {decision.reason}")
        self.decision = decision


def _verifier(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def _parse(token: str) -> Optional[Tuple[str, str]]:
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX or not ids.is_id(parts[1], "credential"):
        return None
    return parts[1], parts[2]


class Authority:
    def __init__(self, store: Store, policy: Policy, clock: Callable[[], float] = time.time,
                 for_migration: bool = False):
        if not getattr(store, "authority_id", None):
            raise ValueError("the store must be initialized with its authority id")
        self.store, self.policy, self.clock = store, policy, clock
        self.authority_id = store.authority_id
        from . import migrations
        schema = store.run(lambda txn: txn.meta().get("schema"))
        if schema is not None and schema > migrations.CURRENT:
            raise migrations.SchemaError(f"the store has schema {schema}, this Grundwerk reads {migrations.CURRENT} "
                                         f"- upgrade Grundwerk")
        if schema is not None and schema < migrations.CURRENT and not for_migration:
            raise migrations.SchemaError(f"the store has schema {schema}, this Grundwerk needs {migrations.CURRENT} "
                                         f"- run `grundwerk migrate` (after a backup)")
        bound = store.run(lambda txn: txn.meta().get("policy_digest"))
        if bound is not None and bound != policy.digest:
            raise ValueError(f"this store was bootstrapped under another policy ({bound}); changing the policy "
                             f"is a migration, not a new Authority(...)")

    # ------------------------------------------------------------ reading state in a transaction

    def _store_identity(self, txn: Txn) -> Dict:
        m = txn.meta()
        return {"authority_id": m["authority_id"], "store_id": m["store_id"], "generation": m["generation"],
                "revision": txn.base_revision}

    def _authenticate(self, txn: Txn, token: str) -> Tuple[Optional[Dict], Optional[Dict], str]:
        """(credential, principal, reason) - both None when not authenticated."""
        parsed = _parse(token)
        if not parsed:
            return None, None, "malformed credential"
        cid, secret = parsed
        cred = txn.get("credentials", cid)
        if not cred or not hmac.compare_digest(cred["verifier"], _verifier(secret)):
            return None, None, "unknown credential"
        if cred.get("revoked_at") is not None:
            return None, None, "credential revoked"
        if cred.get("expires_at") is not None and self.clock() >= cred["expires_at"]:
            return None, None, "credential expired"
        p = txn.get("principals", cred["principal_id"])
        if not p or p["status"] != "active":
            return None, None, "principal not active"
        return cred, p, ""

    def _grants_of(self, txn: Txn, principal_id: str) -> List[Dict]:
        subjects = [principal_id] + sorted(txn.members(f"member_of:{principal_id}"))
        out = []
        for s in subjects:
            for gid in sorted(txn.members(f"grants_of:{s}")):
                g = txn.get("grants", gid)
                if g:
                    out.append(g)
        return out

    def _decide(self, txn: Txn, token: str, scope: Scope, roles: Set[str]) -> Decision:
        d = Decision(outcome="denied", reason="", scope=scope.to_dict(), roles_asked=sorted(roles),
                     store=self._store_identity(txn), policy_version=self.policy.version,
                     policy_digest=self.policy.digest, at=self.clock())
        if txn.meta().get("recovery_required"):
            d.outcome, d.reason = "unavailable", "recovery pending - restored from a backup"
            return self._seal(d)
        cred, p, why = self._authenticate(txn, token)
        if not p:
            d.outcome, d.reason = "unauthenticated", why
            return self._seal(d)
        d.principal = {"authority_id": self.authority_id, "id": p["id"], "kind": p["kind"]}
        permitted = Scope.from_dict(cred.get("scope"))
        if not permitted.contains(scope):
            d.reason = f"the credential is limited to {permitted}"
            return self._seal(d)
        matched = [g for g in self._usable(txn, cred, p)
                   if g["role"] in roles and g["usable_scope"].contains(scope)]
        if matched:
            d.outcome, d.reason = "allowed", "granted"
            d.matched_grants = sorted(g["id"] for g in matched)
            d.matched_roles = sorted({g["role"] for g in matched})
        else:
            d.reason = "no matching grant"
        return self._seal(d)

    def _seal(self, d: Decision) -> Decision:
        body = d.to_dict()
        body.pop("decision_hash", None)
        d.decision_hash = hashing.digest("grundwerk:decision:v1", body)
        return d

    # ------------------------------------------------------------ the check

    def check(self, credential: str, scope: Scope, any_of_roles: Iterable[str]) -> Decision:
        """May the holder of `credential` act with one of `any_of_roles` on `scope`?"""
        roles = set(any_of_roles)
        try:
            return self.store.run(lambda txn: self._decide(txn, credential, scope, roles))
        except (Unavailable, Conflict) as e:
            return self._seal(Decision(outcome="unavailable", reason=str(e), scope=scope.to_dict(),
                                       roles_asked=sorted(roles), policy_version=self.policy.version,
                                       at=self.clock()))

    def whoami(self, credential: str) -> Optional[Dict]:
        """The active principal behind a credential (public record), or None."""
        def read(txn):
            _, p, _ = self._authenticate(txn, credential)
            return self._public(p) if p else None
        return self.store.run(read)

    # ------------------------------------------------------------ administration

    def _usable(self, txn: Txn, cred: Dict, p: Dict) -> List[Dict]:
        """The principal's grants as usable through this credential: within the credential's
        permitted scope and its delegation ceiling - fixed when it was issued (the issuer's
        administering scopes and grantable roles), so a credential never carries privileges
        its issuer could not have given, even ones granted to the principal later."""
        permitted = Scope.from_dict(cred.get("scope"))
        ceiling = [(Scope.from_dict(c["scope"]), set(c["roles"])) for c in cred["ceiling"]]
        out = []
        for g in self._grants_of(txn, p["id"]):
            s = Scope.from_dict(g["scope"]).intersect(permitted)
            for cs, croles in ceiling:
                inside = s.intersect(cs) if s is not None else None
                if inside is not None and g["role"] in croles:
                    out.append({**g, "usable_scope": inside})
        return out

    def _admin_scopes(self, txn: Txn, cred: Dict, p: Dict) -> List[Tuple[Scope, Set[str]]]:
        return [(g["usable_scope"], set(self.policy.administers[g["role"]]))
                for g in self._usable(txn, cred, p) if g["role"] in self.policy.administers]

    @staticmethod
    def _held(txn: Txn) -> None:
        from .store import RecoveryPending
        if txn.meta().get("recovery_required"):
            raise RecoveryPending("restored from a backup - recover it first (grundwerk recover)")

    def _reader(self, actor_token: str, fn: Callable):
        """A read that needs an authenticated actor: fn(txn, actor, can_administer, refuse) in one
        read transaction. Library methods are not network endpoints - but they are written as if
        they were: nothing reads identity state without saying who reads it."""
        def tx(txn):
            self._held(txn)
            cred, p, why = self._authenticate(txn, actor_token)
            if not p:
                raise NotAuthorized(self._seal(Decision("unauthenticated", why, {}, [], at=self.clock(),
                                                        store=self._store_identity(txn))))
            admin = self._admin_scopes(txn, cred, p)

            def can_administer(scope: Scope) -> bool:
                return any(s.contains(scope) for s, _ in admin)

            def refuse(reason: str):
                raise NotAuthorized(self._seal(Decision(
                    "denied", reason, {}, [], principal={"authority_id": self.authority_id, "id": p["id"],
                                                          "kind": p["kind"]},
                    store=self._store_identity(txn), policy_version=self.policy.version,
                    policy_digest=self.policy.digest, at=self.clock())))
            return fn(txn, p, can_administer, refuse)
        return self.store.run(tx)

    def _admin(self, actor_token: str, op: str, fn: Callable, target_for_log: str = "", migration: bool = False):
        """Run an administrative operation: authenticate the actor and apply fn(txn, actor,
        can_administer, can_grant) in one write transaction with a log entry."""
        def tx(txn):
            self._held(txn)
            cred, p, why = self._authenticate(txn, actor_token)
            if not p:
                raise NotAuthorized(self._seal(Decision("unauthenticated", why, {}, [], at=self.clock(),
                                                        store=self._store_identity(txn))))
            admin = self._admin_scopes(txn, cred, p)

            def can_administer(scope: Scope) -> bool:
                return any(s.contains(scope) for s, _ in admin)

            def can_grant(role: str, scope: Scope) -> bool:
                return any(s.contains(scope) and role in grantable for s, grantable in admin)

            def refuse(reason: str):
                raise NotAuthorized(self._seal(Decision(
                    "denied", reason, {}, [], principal={"authority_id": self.authority_id, "id": p["id"],
                                                          "kind": p["kind"]},
                    store=self._store_identity(txn), policy_version=self.policy.version,
                    policy_digest=self.policy.digest, at=self.clock())))

            txn.actor_admin = admin
            result, details = fn(txn, p, can_administer, can_grant, refuse)
            txn.log({"at": self.clock(), "actor": p["id"], "op": op, "target": details.pop("target", target_for_log),
                     "details": details, "policy_version": self.policy.version, "policy_digest": self.policy.digest})
            return result
        return self.store.run(tx, write=True, migration=migration)

    def bootstrap(self, label: str, kind: str = "human") -> Tuple[str, str]:
        """The first principal, with the policy's bootstrap role on the installation - only on
        an empty authority. Returns (principal id, token); the token is shown only here."""
        def tx(txn):
            if txn.all("principals"):
                raise ValueError("already bootstrapped")
            txn.set_meta("policy", self.policy.to_dict())
            txn.set_meta("policy_digest", self.policy.digest)
            pid = self._new_principal(txn, kind, label, None, "bootstrap")
            txn.set_meta("bootstrap_admin", pid)            # recovery reissues this principal's credential
            self._new_grant(txn, pid, self.policy.bootstrap_role, INSTALLATION, "bootstrap")
            cid, token = self._new_credential(txn, pid, None, None, "bootstrap",
                                              ceiling=[(INSTALLATION, set(self.policy.roles))])
            txn.log({"at": self.clock(), "actor": None, "op": "bootstrap", "target": pid,
                     "details": {"role": self.policy.bootstrap_role, "credential": cid},
                     "policy_version": self.policy.version, "policy_digest": self.policy.digest})
            return pid, token
        return self.store.run(tx, write=True)

    # record constructors (inside a write transaction)

    def _new_principal(self, txn, kind, label, namespace, created_by) -> str:
        if kind not in KINDS:
            raise ValueError(f"kind {kind!r}: one of {KINDS}")
        pid = ids.new_id(kind)
        txn.put("principals", pid, {"id": pid, "kind": kind, "label": label, "status": "active",
                                    "namespace": namespace, "created_at": self.clock(), "created_by": created_by})
        return pid

    def _new_grant(self, txn, subject, role, scope: Scope, created_by) -> str:
        gid = ids.new_id("grant")
        txn.put("grants", gid, {"id": gid, "subject": subject, "role": role, "scope": scope.to_dict(),
                                "created_at": self.clock(), "created_by": created_by})
        txn.index_add(f"grants_of:{subject}", gid)
        return gid

    def _new_credential(self, txn, principal_id, scope: Optional[Scope], expires_at, created_by,
                        ceiling: List[Tuple[Scope, Set[str]]]) -> Tuple[str, str]:
        cid = ids.new_id("credential")
        secret = secrets.token_urlsafe(32)
        limit = scope or INSTALLATION
        bounded = [{"scope": inside.to_dict(), "roles": sorted(roles)}
                   for s, roles in ceiling for inside in [s.intersect(limit)] if inside is not None and roles]
        txn.put("credentials", cid, {"id": cid, "principal_id": principal_id, "verifier": _verifier(secret),
                                     "scope": limit.to_dict(), "ceiling": bounded, "created_at": self.clock(),
                                     "created_by": created_by, "expires_at": expires_at, "revoked_at": None})
        txn.index_add(f"credentials_of:{principal_id}", cid)
        return cid, f"{TOKEN_PREFIX}.{cid}.{secret}"

    @staticmethod
    def _home(p: Dict) -> Scope:
        return Scope(namespace=p["namespace"]) if p.get("namespace") else INSTALLATION

    # operations

    def create_principal(self, actor: str, kind: str, label: str, namespace: Optional[str] = None) -> str:
        home = Scope(namespace=namespace) if namespace else INSTALLATION

        def op(txn, p, can_administer, can_grant, refuse):
            if not can_administer(home):
                refuse(f"may not create principals in {home}")
            pid = self._new_principal(txn, kind, label, namespace, p["id"])
            return pid, {"target": pid, "kind": kind, "namespace": namespace}
        return self._admin(actor, "principal.create", op)

    def rename_principal(self, actor: str, principal_id: str, label: str) -> None:
        def op(txn, p, can_administer, can_grant, refuse):
            q = txn.get("principals", principal_id) or refuse("no such principal")
            if not can_administer(self._home(q)):
                refuse("may not change this principal")
            txn.put("principals", principal_id, {**q, "label": label})
            return None, {"target": principal_id}
        self._admin(actor, "principal.rename", op)

    def set_status(self, actor: str, principal_id: str, status: str) -> None:
        if status not in ("active", "disabled"):
            raise ValueError("status: active or disabled")

        def op(txn, p, can_administer, can_grant, refuse):
            q = txn.get("principals", principal_id) or refuse("no such principal")
            if not can_administer(self._home(q)):
                refuse("may not change this principal")
            # re-enabling restores the principal's grants: the actor must be able to grant them
            if status == "active":
                for g in self._grants_of(txn, principal_id):
                    if not can_grant(g["role"], Scope.from_dict(g["scope"])):
                        refuse(f"re-enabling would restore {g['role']} on {Scope.from_dict(g['scope'])}")
            txn.put("principals", principal_id, {**q, "status": status})
            return None, {"target": principal_id, "status": status}
        self._admin(actor, "principal.status", op)

    def issue_credential(self, actor: str, principal_id: str, scope: Optional[Scope] = None,
                         expires_in: Optional[float] = None) -> Tuple[str, str]:
        """A new credential for a principal - rotation is issue + revoke, the principal's id
        unchanged. Issuing one is acting as that principal: the actor must be able to grant
        everything the principal holds within the credential's scope."""
        limit = scope or INSTALLATION
        if expires_in is not None and (not isinstance(expires_in, (int, float)) or isinstance(expires_in, bool)
                                       or not math.isfinite(expires_in) or expires_in <= 0):
            raise ValueError(f"expires_in {expires_in!r}: a finite number of seconds above 0, or None")

        def op(txn, p, can_administer, can_grant, refuse):
            q = txn.get("principals", principal_id) or refuse("no such principal")
            if not can_administer(self._home(q)):
                refuse("may not issue credentials for this principal")
            for g in self._grants_of(txn, principal_id):
                gs = Scope.from_dict(g["scope"])
                inside = limit if gs.contains(limit) else gs if limit.contains(gs) else None
                if inside is not None and not can_grant(g["role"], inside):
                    refuse(f"the credential would carry {g['role']} on {inside}")
            expires_at = self.clock() + expires_in if expires_in is not None else None
            cid, token = self._new_credential(txn, principal_id, scope, expires_at, p["id"],
                                              ceiling=txn.actor_admin)
            return (cid, token), {"target": principal_id, "credential": cid, "scope": limit.to_dict(),
                                  "expires_at": expires_at}
        return self._admin(actor, "credential.issue", op)

    def revoke_credential(self, actor: str, credential_id: str) -> None:
        def op(txn, p, can_administer, can_grant, refuse):
            c = txn.get("credentials", credential_id) or refuse("no such credential")
            q = txn.get("principals", c["principal_id"])
            if c["principal_id"] != p["id"] and not can_administer(self._home(q)):
                refuse("may not revoke this credential")
            if c.get("revoked_at") is None:
                txn.put("credentials", credential_id, {**c, "revoked_at": self.clock(), "revoked_by": p["id"]})
            return None, {"target": c["principal_id"], "credential": credential_id}
        self._admin(actor, "credential.revoke", op)

    def create_group(self, actor: str, name: str, namespace: Optional[str] = None) -> str:
        home = Scope(namespace=namespace) if namespace else INSTALLATION

        def op(txn, p, can_administer, can_grant, refuse):
            if not can_administer(home):
                refuse(f"may not create groups in {home}")
            key = f"group_name:{namespace or ''}:{name}"
            if txn.members(key):
                raise ValueError(f"group {name!r} exists in {home}")
            gid = ids.new_id("group")
            txn.put("groups", gid, {"id": gid, "name": name, "namespace": namespace, "created_at": self.clock(),
                                    "created_by": p["id"]})
            txn.index_add(key, gid)
            return gid, {"target": gid, "name": name, "namespace": namespace}
        return self._admin(actor, "group.create", op)

    def add_member(self, actor: str, group_id: str, principal_id: str) -> None:
        """Joining a group confers its grants: the actor must be able to grant every one."""
        def op(txn, p, can_administer, can_grant, refuse):
            g = txn.get("groups", group_id) or refuse("no such group")
            if not txn.get("principals", principal_id):
                refuse("no such principal")
            if not can_administer(self._home(g)):
                refuse("may not change this group")
            for gr in (txn.get("grants", x) for x in txn.members(f"grants_of:{group_id}")):
                if gr and not can_grant(gr["role"], Scope.from_dict(gr["scope"])):
                    refuse(f"membership would confer {gr['role']} on {Scope.from_dict(gr['scope'])}")
            txn.index_add(f"member_of:{principal_id}", group_id)
            txn.index_add(f"members:{group_id}", principal_id)
            return None, {"target": group_id, "principal": principal_id}
        self._admin(actor, "group.add_member", op)

    def remove_member(self, actor: str, group_id: str, principal_id: str) -> None:
        def op(txn, p, can_administer, can_grant, refuse):
            g = txn.get("groups", group_id) or refuse("no such group")
            if not can_administer(self._home(g)):
                refuse("may not change this group")
            txn.index_remove(f"member_of:{principal_id}", group_id)
            txn.index_remove(f"members:{group_id}", principal_id)
            return None, {"target": group_id, "principal": principal_id}
        self._admin(actor, "group.remove_member", op)

    def grant(self, actor: str, subject: str, role: str, scope: Scope) -> str:
        def op(txn, p, can_administer, can_grant, refuse):
            s = txn.get("principals", subject) or txn.get("groups", subject)
            if not s:
                refuse("no such principal or group")
            if not can_grant(role, scope):
                refuse(f"may not grant {role} on {scope}")
            if s.get("status") == "disabled":
                refuse("the principal is disabled")
            gid = self._new_grant(txn, subject, role, scope, p["id"])
            return gid, {"target": subject, "grant": gid, "role": role, "scope": scope.to_dict()}
        return self._admin(actor, "grant.create", op)

    def revoke_grant(self, actor: str, grant_id: str) -> None:
        def op(txn, p, can_administer, can_grant, refuse):
            g = txn.get("grants", grant_id) or refuse("no such grant")
            if not can_grant(g["role"], Scope.from_dict(g["scope"])):
                refuse(f"may not revoke {g['role']} on {Scope.from_dict(g['scope'])}")
            txn.delete("grants", grant_id)
            txn.index_remove(f"grants_of:{g['subject']}", grant_id)
            return None, {"target": g["subject"], "grant": grant_id, "role": g["role"], "scope": g["scope"]}
        self._admin(actor, "grant.revoke", op)

    def new_generation(self, actor: str) -> str:
        """After restoring or copying a backup of the same authority: a new generation before it
        serves, so decisions made after the restore cannot share an identity with decisions made
        before it. Installation administrators only."""
        def op(txn, p, can_administer, can_grant, refuse):
            if not can_administer(INSTALLATION):
                refuse("installation administrators only")
            gen = ids.new_id("generation")
            txn.set_meta("generation", gen)
            return gen, {"target": self.authority_id, "generation": gen}
        return self._admin(actor, "store.new_generation", op)

    # ------------------------------------------------------------ migration

    def migrate(self, actor: str, backup_path: str) -> Dict:
        """Bring the store to the current schema - installation administrators only, exclusively:

        1. hold the store (`meta.migrating`): every other write refuses until the migration is done
           (decisions continue);
        2. take a backup of the held store into `backup_path` and verify it key by key against the
           live store - only then change anything (not repeated when resuming an interrupted run);
        3. run the steps, one transaction each, the schema version and the progress written with each
           step's changes - an interrupted migration resumes at the step it was in;
        4. release the store.
        Open the Authority with for_migration=True for a store at an older schema."""
        from . import migrations

        def begin(txn, p, can_administer, can_grant, refuse):
            if not can_administer(INSTALLATION):
                refuse("migrations are for installation administrators")
            meta = txn.meta()
            state = meta.get("migration")
            schema = meta.get("schema", 1)
            if state is None:
                if schema >= migrations.CURRENT:
                    return None, {"target": self.authority_id, "nothing": True}
                state = {"from": schema, "to": migrations.CURRENT, "at": schema, "backup": None}
            txn.set_meta("migrating", True)
            txn.set_meta("migration", state)
            return state, {"target": self.authority_id, **state}
        state = self._admin(actor, "store.migration.begin", begin, migration=True)
        if state is None:
            return {"migrated": False, "schema": migrations.CURRENT}
        if not state.get("backup"):
            from . import archive
            archive.create(self.store, backup_path)
            checked = archive.verify_best(self.store, backup_path)      # full, else live - recorded which

            def record(txn, p, can_administer, can_grant, refuse):
                st = {**txn.meta()["migration"], "backup": {"path": backup_path, "verified": checked["level"]}}
                txn.set_meta("migration", st)
                return st, {"target": self.authority_id, "backup": st["backup"]}
            state = self._admin(actor, "store.migration.backup", record, migration=True)
        for version in range(state["at"], state["to"]):
            step = migrations.STEPS[version]

            def run_step(txn, p, can_administer, can_grant, refuse, version=version, step=step):
                step(txn)
                st = {**txn.meta()["migration"], "at": version + 1}
                txn.set_meta("migration", st)
                txn.set_meta("schema", version + 1)
                return st, {"target": self.authority_id, "from": version, "to": version + 1}
            state = self._admin(actor, "store.migration.step", run_step, migration=True)

        def finish(txn, p, can_administer, can_grant, refuse):
            txn.set_meta("migrating", False)
            txn.set_meta("migration", None)
            return None, {"target": self.authority_id, "schema": state["to"]}
        self._admin(actor, "store.migration.finish", finish, migration=True)
        return {"migrated": True, "from": state["from"], "schema": state["to"], "backup": state["backup"]}

    # ------------------------------------------------------------ reading

    @staticmethod
    def _public(p: Dict) -> Dict:
        return {k: p[k] for k in ("id", "kind", "label", "status", "namespace", "created_at")}

    def entity_hash(self, actor: str, principal_id: str) -> str:
        """The hash of a principal's public record (a version, not an identity: a rename
        changes it, the id never) - for the principal itself or an administrator of its home."""
        def read(txn, p, can_administer, refuse):
            q = txn.get("principals", principal_id) or refuse("no such principal")
            if q["id"] != p["id"] and not can_administer(self._home(q)):
                refuse("may not read this principal")
            return hashing.digest("grundwerk:principal:v1", {"authority_id": self.authority_id, **self._public(q)})
        return self._reader(actor, read)

    def export(self, actor: str) -> Dict:
        """Everything except secrets (no verifiers, no tokens) - installation administrators only."""
        def read(txn, p, can_administer, refuse):
            if not can_administer(INSTALLATION):
                refuse("the export is for installation administrators")
            groups = txn.all("groups")
            return {
                "authority": self._store_identity(txn),
                "principals": sorted((self._public(p) for p in txn.all("principals").values()), key=lambda x: x["id"]),
                "groups": sorted(({**g, "members": sorted(txn.members(f"members:{gid}"))}
                                  for gid, g in groups.items()), key=lambda x: x["id"]),
                "grants": sorted(txn.all("grants").values(), key=lambda x: x["id"]),
                "credentials": sorted(({k: v for k, v in c.items() if k != "verifier"}
                                       for c in txn.all("credentials").values()), key=lambda x: x["id"]),
            }
        return self._reader(actor, read)

    def log(self, actor: str, since_revision: int = 0) -> List[Dict]:
        """The administrative log - installation administrators only."""
        def read(txn, p, can_administer, refuse):
            if not can_administer(INSTALLATION):
                refuse("the log is for installation administrators")
        self._reader(actor, read)
        return self.store.log_entries(since_revision)
