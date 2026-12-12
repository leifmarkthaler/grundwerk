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
import contextvars
import math
import re
import secrets
import time
from dataclasses import asdict, dataclass, field, replace
from types import MappingProxyType
from typing import Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

from . import hashing, ids, names
from .scope import INSTALLATION, Scope
from .store import Conflict, Store, Txn, Unavailable

KINDS = ("human", "service", "worker", "node")    # node: a machine enrolled at this authority (decision 0012)
TOKEN_PREFIX = "gw"


INFRA = "grundwerk"                      # the reserved domain of Grundwerk's own roles
INFRA_VERSION = "grundwerk-infra/1"
INFRA_ADMIN = "grundwerk.admin"
INFRA_ROLES = ("grundwerk.node",          # a node agent: report its own heartbeats and descriptors
               "grundwerk.node.enroll",   # create enrollment codes
               "grundwerk.node.manage",   # disable, revoke, retire, re-enroll nodes
               "grundwerk.discover")      # discover nodes and resources


# A policy domain is a machine identifier: ASCII lowercase letters, digits and '-', at least one
# letter or digit, checked to its end (decision 0020; K2). Domains registered by 0.1.3 or earlier
# passed `isalnum()`, which accepts letters and digits of every script: such a stored domain is still
# loaded (legacy_domain_problem names it, `grundwerk doctor` reports it), never renamed.
DOMAIN = re.compile(r"(?=.*[a-z0-9])[a-z0-9-]+")
_LOADING = contextvars.ContextVar("grundwerk_policy_loading", default=False)


def check_new_domain(domain) -> None:
    """For a domain being registered: the ASCII rule."""
    if not isinstance(domain, str) or not DOMAIN.fullmatch(domain):
        raise ValueError(f"domain {domain!r}: ASCII lowercase letters, digits and '-' "
                         f"(at least one letter or digit)")


def _legacy_domain_ok(domain) -> bool:
    """The rule of 0.1.3 and earlier - only for loading what a store already holds."""
    return isinstance(domain, str) and bool(domain) and "." not in domain and domain == domain.lower() \
        and all(c.isalpha() or c.isnumeric() or c == "-" for c in domain) \
        and any(c != "-" for c in domain)              # == 0.1.3's domain.replace("-", "").isalnum()


def legacy_domain_problem(domain) -> Optional[str]:
    """Why a stored domain would not be accepted for registration today (None: it would)."""
    try:
        check_new_domain(domain)
        return None
    except ValueError:
        odd = sorted({f"U+{ord(c):04X}" for c in str(domain) if not ("a" <= c <= "z" or "0" <= c <= "9" or c == "-")})
        return f"not ASCII: {', '.join(odd)}" if odd else "not a valid domain"


def domain_of(role: str) -> str:
    return role.split(".", 1)[0] if "." in role else ""


@dataclass(frozen=True)
class Policy:
    """One domain's roles: which administer, and which roles each may grant. An application
    supplies its own (Gleitzeit's role table); every role carries the domain as its prefix.

        Policy(domain="gleitzeit",
               administers={"gleitzeit.admin": {"gleitzeit.admin", "gleitzeit.runner"},
                            "gleitzeit.ns-admin": {"gleitzeit.runner"}},
               bootstrap_role="gleitzeit.admin", version="gleitzeit-roles/1")

    Immutable, and bound to the store by its digest when the domain is registered: an authority
    refuses to open a store whose registered policy differs - changing what roles may grant is a
    deliberate migration, never a silent widening. The domain `grundwerk` is Grundwerk's own
    (infra_policy), never an application's."""
    domain: str
    administers: Mapping[str, FrozenSet[str]]
    bootstrap_role: str
    version: str

    def __post_init__(self):
        frozen = MappingProxyType({str(r): frozenset(map(str, g)) for r, g in dict(self.administers).items()})
        object.__setattr__(self, "administers", frozen)
        if _LOADING.get():
            if not _legacy_domain_ok(self.domain):
                raise ValueError(f"stored domain {self.domain!r}: not a domain even by the rule of 0.1.3")
        else:
            check_new_domain(self.domain)
        foreign = sorted(r for r in self.roles if domain_of(r) != self.domain or r == self.domain + ".")
        if foreign:
            raise ValueError(f"roles outside the domain {self.domain!r}: {foreign} - every role is '{self.domain}.<name>'")
        if self.bootstrap_role not in self.administers:
            raise ValueError("bootstrap_role must be an administering role")

    def to_dict(self) -> Dict:
        return {"domain": self.domain, "administers": {r: sorted(g) for r, g in sorted(self.administers.items())},
                "bootstrap_role": self.bootstrap_role, "version": self.version}

    @classmethod
    def from_dict(cls, d: Dict) -> "Policy":
        """A policy given for registration or comparison: the domain must meet today's rule."""
        return cls(domain=d["domain"], administers=d["administers"], bootstrap_role=d["bootstrap_role"],
                   version=d["version"])

    @classmethod
    def load(cls, d: Dict) -> "Policy":
        """A policy as a store (or a backup of one) holds it: a domain registered under the rule of
        0.1.3 and earlier still loads - its digest, roles and decisions are unchanged."""
        token = _LOADING.set(True)
        try:
            return cls.from_dict(d)
        finally:
            _LOADING.reset(token)

    @property
    def digest(self) -> str:
        return hashing.digest("grundwerk:policy:v2", self.to_dict())

    @property
    def roles(self) -> FrozenSet[str]:
        return frozenset(self.administers) | frozenset(r for g in self.administers.values() for r in g)


def infra_policy(domains: Iterable[str] = ()) -> Policy:
    """Grundwerk's own policy - code, not configuration: `grundwerk.admin` administers the
    infrastructure roles, including one decider role per registered application domain."""
    deciders = {f"{INFRA}.decide.{d}" for d in domains}
    return Policy(domain=INFRA, administers={INFRA_ADMIN: {INFRA_ADMIN, *INFRA_ROLES} | deciders},
                  bootstrap_role=INFRA_ADMIN, version=INFRA_VERSION)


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
    domain: Optional[str] = None                   # the domain of the roles asked
    policy_version: Optional[str] = None           # that domain's policy
    policy_digest: Optional[str] = None
    requester: Optional[Dict] = None               # decide_for: who asked {principal, matched_grants}
    # v4 (0.1.5): the caller's context and nonce, echoed - never evaluated. The context is held as a
    # read-only deep snapshot (shares nothing with the caller's objects); to_dict() gives plain copies.
    # The Decision itself is a mutable dataclass: a field can be reassigned (assigning `context`
    # stores a new snapshot) - after which the decision no longer verifies. Full immutability deferred.
    context: Optional[Mapping] = None
    nonce: Optional[str] = None
    at: float = 0.0
    decision_hash: Optional[str] = None

    # The decision as the client received it (every field, also ones a newer server added) - what to
    # keep as evidence and verify with hashing.verify_decision. Not a field: not part of the hash.
    received = None

    def __post_init__(self):
        self.context = None if self.context is None else hashing.freeze(self.context)

    def __setattr__(self, name, value):
        if name == "context" and value is not None:
            value = hashing.freeze(value)
        object.__setattr__(self, name, value)

    @property
    def allowed(self) -> bool:
        return self.outcome == "allowed"

    def to_dict(self) -> Dict:
        out = asdict(replace(self, context=None))
        out["context"] = hashing.thaw(self.context)
        return out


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
    def __init__(self, store: Store, *policies: Policy, clock: Callable[[], float] = time.time,
                 for_migration: bool = False):
        """`policies`: the application policies this caller expects - each must equal the one
        registered for its domain (refused otherwise); not yet registered ones are registered by
        bootstrap. The registered policies themselves are read from the store."""
        if not getattr(store, "authority_id", None):
            raise ValueError("the store must be initialized with its authority id")
        self.store, self.clock = store, clock
        self.expected = {pol.domain: pol for pol in policies}
        if INFRA in self.expected:
            raise ValueError("the domain 'grundwerk' is Grundwerk's own - an application policy cannot use it")
        self.authority_id = store.authority_id
        from . import migrations
        meta = store.run(lambda txn: txn.meta())
        schema = meta.get("schema")
        if schema is not None and schema > migrations.CURRENT:
            raise migrations.SchemaError(f"the store has schema {schema}, this Grundwerk reads {migrations.CURRENT} "
                                         f"- upgrade Grundwerk")
        if schema is not None and schema < migrations.CURRENT and not for_migration:
            raise migrations.SchemaError(f"the store has schema {schema}, this Grundwerk needs {migrations.CURRENT} "
                                         f"- run `grundwerk migrate` (after a backup)")
        registered = meta.get("policies") or {}
        for domain, pol in self.expected.items():
            if domain in registered and Policy.load(registered[domain]).digest != pol.digest:
                raise ValueError(f"the store's policy for {domain!r} is another one "
                                 f"({Policy.load(registered[domain]).version}); changing a policy is a migration")

    # ------------------------------------------------------------ the policies, read in the transaction

    def _policies(self, txn: Txn) -> Dict[str, Policy]:
        apps = {d: Policy.load(v) for d, v in (txn.meta().get("policies") or {}).items()}
        return {**apps, INFRA: infra_policy(apps)}

    def _grantable(self, txn: Txn, role: str) -> Optional[FrozenSet[str]]:
        """The roles `role` may grant - from its own domain's policy (None: it administers nothing)."""
        pol = self._policies(txn).get(domain_of(role))
        return pol.administers.get(role) if pol else None

    # ------------------------------------------------------------ reading state in a transaction

    def _store_identity(self, txn: Txn) -> Dict:
        m = txn.meta()
        return {"authority_id": m["authority_id"], "store_id": m["store_id"], "generation": m["generation"],
                "revision": txn.base_revision}

    def _authenticate(self, txn: Txn, token: str) -> Tuple[Optional[Dict], Optional[Dict], str]:
        """(credential, principal, reason) - both None when not authenticated."""
        parsed = _parse(token)
        if parsed:
            cid, secret = parsed
            cred = txn.get("credentials", cid)
            if not cred or cred.get("legacy") or not hmac.compare_digest(cred["verifier"], _verifier(secret)):
                return None, None, "unknown credential"
        elif isinstance(token, str) and 16 <= len(token) <= 512:
            # an imported legacy token (an application's old shared token): found by its whole hash
            found = sorted(txn.members(f"legacy:{_verifier(token)}"))
            cred = txn.get("credentials", found[0]) if found else None
            if not cred or not cred.get("legacy") or not hmac.compare_digest(cred["verifier"], _verifier(token)):
                return None, None, "unknown credential"
        else:
            return None, None, "malformed credential"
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

    def _base_decision(self, txn: Txn, scope: Scope, roles: Set[str]) -> Decision:
        domains = {domain_of(r) for r in roles}
        if len(domains) != 1:
            raise ValueError(f"the roles asked must be of one domain, got {sorted(domains)}")
        domain = domains.pop()
        pol = self._policies(txn).get(domain)
        return Decision(outcome="denied", reason="", scope=scope.to_dict(), roles_asked=sorted(roles),
                        store=self._store_identity(txn), domain=domain,
                        policy_version=pol.version if pol else None, policy_digest=pol.digest if pol else None,
                        at=self.clock())

    def _judge(self, txn: Txn, d: Decision, cred: Dict, p: Dict, scope: Scope, roles: Set[str]) -> Decision:
        d.principal = {"authority_id": self.authority_id, "id": p["id"], "kind": p["kind"]}
        if d.policy_version is None:
            d.reason = f"no policy registered for the domain {d.domain!r}"
            return d
        permitted = Scope.from_dict(cred.get("scope"))
        if not permitted.contains(scope):
            d.reason = f"the credential is limited to {permitted}"
            return d
        matched = [g for g in self._usable(txn, cred, p)
                   if g["role"] in roles and g["usable_scope"].contains(scope)]
        if matched:
            d.outcome, d.reason = "allowed", "granted"
            d.matched_grants = sorted(g["id"] for g in matched)
            d.matched_roles = sorted({g["role"] for g in matched})
        else:
            d.reason = "no matching grant"
        return d

    def _decide(self, txn: Txn, token: str, scope: Scope, roles: Set[str], bind=(None, None)) -> Decision:
        d = self._base_decision(txn, scope, roles)
        if txn.meta().get("recovery_required"):
            d.outcome, d.reason = "unavailable", "recovery pending - restored from a backup"
            return self._seal(d, bind)
        cred, p, why = self._authenticate(txn, token)
        if not p:
            d.outcome, d.reason = "unauthenticated", why
            return self._seal(d, bind)
        return self._seal(self._judge(txn, d, cred, p, scope, roles), bind)

    def _seal(self, d: Decision, bind=(None, None)) -> Decision:
        """Hash the decision (v4), with the caller's context and nonce echoed - they are attached
        after the judgement: policy evaluation never sees them."""
        d.context, d.nonce = bind
        d.decision_hash = hashing.decision_hash(d.to_dict())
        return d

    @staticmethod
    def _bind(context, nonce):
        """Validated before any transaction; a ContextError (ValueError) is never a decision."""
        return hashing.check_context(context), hashing.check_nonce(nonce)

    # ------------------------------------------------------------ the check

    def check(self, credential: str, scope: Scope, any_of_roles: Iterable[str], context=None,
              nonce: Optional[str] = None) -> Decision:
        """May the holder of `credential` act with one of `any_of_roles` (one domain) on `scope`?
        For trusted local callers; an application service asks through decide_for. `context` and
        `nonce` (v4 rules, docs/decision-hash.md) are echoed in the decision, never evaluated."""
        roles = set(any_of_roles)
        bind = self._bind(context, nonce)
        try:
            return self.store.run(lambda txn: self._decide(txn, credential, scope, roles, bind))
        except (Unavailable, Conflict) as e:
            return self._seal(Decision(outcome="unavailable", reason=str(e), scope=scope.to_dict(),
                                       roles_asked=sorted(roles), at=self.clock()), bind)

    def decide_for(self, requester: str, credential: str, scope: Scope, any_of_roles: Iterable[str],
                   context=None, nonce: Optional[str] = None) -> Decision:
        """A decision asked by an application service (`requester`'s own credential) about someone
        else's `credential` - what /v1/decisions answers. In one transaction: the requester must
        hold `grundwerk.decide.<domain>` on a scope containing `scope` for the one domain of the
        roles asked; only then is the subject judged. A requester without it gets NotAuthorized
        and learns nothing that depends on the subject's credential."""
        roles = set(any_of_roles)
        bind = self._bind(context, nonce)

        def tx(txn):
            self._held(txn)
            d = self._base_decision(txn, scope, roles)
            rcred, rp, why = self._authenticate(txn, requester)
            if not rp:
                raise NotAuthorized(self._seal(Decision("unauthenticated", why, scope.to_dict(), sorted(roles),
                                                        store=self._store_identity(txn), at=self.clock()), bind))
            decider = f"{INFRA}.decide.{d.domain}"
            asked = [g for g in self._usable(txn, rcred, rp) if g["role"] == decider and g["usable_scope"].contains(scope)]
            if not asked:
                raise NotAuthorized(self._seal(Decision(
                    "denied", f"the requester may not ask decisions for {d.domain!r} on {scope}", scope.to_dict(),
                    sorted(roles), principal={"authority_id": self.authority_id, "id": rp["id"], "kind": rp["kind"]},
                    store=self._store_identity(txn), at=self.clock()), bind))
            d.requester = {"principal": {"authority_id": self.authority_id, "id": rp["id"], "kind": rp["kind"]},
                           "matched_grants": sorted(g["id"] for g in asked)}
            cred, p, why = self._authenticate(txn, credential)
            if not p:
                d.outcome, d.reason = "unauthenticated", why
                return self._seal(d, bind)
            return self._seal(self._judge(txn, d, cred, p, scope, roles), bind)
        return self.store.run(tx)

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
        its issuer could not have given, even ones granted to the principal later - or roles of
        a domain registered after it was issued."""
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

    def _admin_scopes(self, txn: Txn, cred: Dict, p: Dict) -> List[Tuple[Scope, Set[str], str]]:
        """(scope, grantable roles, administering role) - each grantable set from the role's own
        domain: an application's administrator grants that application's roles, never another's."""
        out = []
        for g in self._usable(txn, cred, p):
            grantable = self._grantable(txn, g["role"])
            if grantable is not None:
                out.append((g["usable_scope"], set(grantable), g["role"]))
        return out

    @staticmethod
    def _held(txn: Txn) -> None:
        from .store import RecoveryPending
        if txn.meta().get("recovery_required"):
            raise RecoveryPending("restored from a backup - recover it first (grundwerk recover)")

    def _refuser(self, txn, p):
        def refuse(reason: str):
            raise NotAuthorized(self._seal(Decision(
                "denied", reason, {}, [], principal={"authority_id": self.authority_id, "id": p["id"],
                                                      "kind": p["kind"]},
                store=self._store_identity(txn), at=self.clock())))
        return refuse

    def _reader(self, actor_token: str, fn: Callable):
        """A read that needs an authenticated actor: fn(txn, actor, can, refuse) in one read
        transaction (`can`: see _admin). Library methods are not network endpoints - but they are
        written as if they were: nothing reads identity state without saying who reads it."""
        def tx(txn):
            self._held(txn)
            cred, p, why = self._authenticate(txn, actor_token)
            if not p:
                raise NotAuthorized(self._seal(Decision("unauthenticated", why, {}, [], at=self.clock(),
                                                        store=self._store_identity(txn))))
            return fn(txn, p, self._capabilities(txn, cred, p), self._refuser(txn, p))
        return self.store.run(tx)

    def _capabilities(self, txn, cred, p):
        admin = self._admin_scopes(txn, cred, p)
        usable = self._usable(txn, cred, p)

        class Can:
            @staticmethod
            def administer(scope: Scope) -> bool:                 # any domain's administering role
                return any(s.contains(scope) for s, _, _ in admin)

            @staticmethod
            def administer_infra(scope: Scope) -> bool:           # grundwerk.admin
                return any(s.contains(scope) and r == INFRA_ADMIN for s, _, r in admin)

            @staticmethod
            def grant(role: str, scope: Scope) -> bool:           # role's own domain decides
                return any(s.contains(scope) and role in grantable for s, grantable, _ in admin)

            @staticmethod
            def hold(roles, scope: Scope) -> bool:                # holds one of `roles` on a containing scope
                wanted = {roles} if isinstance(roles, str) else set(roles)
                return any(g["role"] in wanted and g["usable_scope"].contains(scope) for g in usable)

            ceiling = [(s, grantable) for s, grantable, _ in admin]
        return Can

    def _covers(self, txn, can, principal_id: str) -> Optional[str]:
        """Cross-domain protection: the actor must be able to grant every grant the principal holds
        (directly and through its groups) - else the reason. Changing a principal or taking away its
        credentials or memberships must not reach into another domain's authority."""
        for g in self._grants_of(txn, principal_id):
            if not can.grant(g["role"], Scope.from_dict(g["scope"])):
                return f"the principal holds {g['role']} on {Scope.from_dict(g['scope'])}, which the actor cannot grant"
        return None

    def _usable_infra_admins(self, txn) -> int:
        """Active principals that can act as grundwerk.admin on the installation through at least one
        valid credential."""
        n = 0
        for pid, p in txn.all("principals").items():
            if p["status"] != "active":
                continue
            for cid in txn.members(f"credentials_of:{pid}"):
                c = txn.get("credentials", cid)
                if not c or c.get("revoked_at") is not None or \
                        (c.get("expires_at") is not None and self.clock() >= c["expires_at"]):
                    continue
                if any(g["role"] == INFRA_ADMIN and g["usable_scope"] == INSTALLATION for g in self._usable(txn, c, p)):
                    n += 1
                    break
        return n

    def _admin(self, actor_token: str, op: str, fn: Callable, target_for_log: str = "", migration: bool = False,
               guard_last_admin: bool = False):
        """Run an administrative operation: authenticate the actor and apply fn(txn, actor, can,
        refuse) in one write transaction with a log entry - the check and the change together.
        `guard_last_admin`: refuse if the change would leave no usable infrastructure administrator."""
        def tx(txn):
            self._held(txn)
            cred, p, why = self._authenticate(txn, actor_token)
            if not p:
                raise NotAuthorized(self._seal(Decision("unauthenticated", why, {}, [], at=self.clock(),
                                                        store=self._store_identity(txn))))
            can = self._capabilities(txn, cred, p)
            refuse = self._refuser(txn, p)
            before = self._usable_infra_admins(txn) if guard_last_admin else 0
            result, details = fn(txn, p, can, refuse)
            if guard_last_admin and before > 0 and self._usable_infra_admins(txn) == 0 \
                    and not details.pop("explicit_last", False):
                refuse("this would leave no usable infrastructure administrator (grundwerk.admin) - keep one, "
                       "or recover locally (grundwerk local-admin)")
            details.pop("explicit_last", None)
            txn.log({"at": self.clock(), "actor": p["id"], "op": op, "target": details.pop("target", target_for_log),
                     "details": details})
            return result
        return self.store.run(tx, write=True, migration=migration)

    def bootstrap(self, label: str, kind: str = "human") -> Tuple[str, str]:
        """The first principal on an empty authority: `grundwerk.admin` on the installation and, for
        every application policy given to the Authority (registered now), its bootstrap role - one
        grant each. Without application policies: an infrastructure-only authority. Returns
        (principal id, token); the token is shown only here."""
        def tx(txn):
            if txn.all("principals"):
                raise ValueError("already bootstrapped")
            registered = dict(txn.meta().get("policies") or {})
            for domain, pol in self.expected.items():
                if domain not in registered:
                    check_new_domain(domain)
                registered.setdefault(domain, pol.to_dict())
            txn.set_meta("policies", registered)
            pols = self._policies(txn)
            pid = self._new_principal(txn, kind, label, None, "bootstrap")
            txn.set_meta("bootstrap_admin", pid)            # recovery reissues this principal's credential
            roles = [INFRA_ADMIN] + [pol.bootstrap_role for d, pol in sorted(pols.items()) if d != INFRA]
            for role in roles:
                self._new_grant(txn, pid, role, INSTALLATION, "bootstrap")
            every = set().union(*(pol.roles for pol in pols.values()))
            cid, token = self._new_credential(txn, pid, None, None, "bootstrap", ceiling=[(INSTALLATION, every)])
            txn.log({"at": self.clock(), "actor": None, "op": "bootstrap", "target": pid,
                     "details": {"roles": roles, "credential": cid,
                                 "policies": {d: pol.digest for d, pol in pols.items()}}})
            return pid, token
        return self.store.run(tx, write=True)

    def register_domain(self, actor: str, policy: Policy, first_admin: str,
                        decider: Optional[str] = None) -> Tuple[str, str]:
        """Register another application's policy - `grundwerk.admin` on the installation only. In
        the same transaction, the one narrow cross-domain exception: `first_admin` gets the
        policy's bootstrap role and a new credential whose ceiling is that domain's roles (no
        existing credential carries a new domain's roles - ceilings are fixed at issue). Optionally
        `decider` (the application's service principal) gets `grundwerk.decide.<domain>`.
        Returns the first administrator's (credential id, token)."""
        if policy.domain == INFRA:
            raise ValueError("the domain 'grundwerk' is Grundwerk's own")
        check_new_domain(policy.domain)

        def op(txn, p, can, refuse):
            if not can.administer_infra(INSTALLATION):
                refuse("registering a domain is for infrastructure administrators (grundwerk.admin)")
            registered = dict(txn.meta().get("policies") or {})
            if policy.domain in registered:
                raise ValueError(f"the domain {policy.domain!r} is registered - changing its policy is a migration")
            q = txn.get("principals", first_admin)
            if not q or q["status"] != "active":
                refuse("the first administrator must be an active principal")
            registered[policy.domain] = policy.to_dict()
            txn.set_meta("policies", registered)
            gid = self._new_grant(txn, first_admin, policy.bootstrap_role, INSTALLATION, p["id"])
            cid, token = self._new_credential(txn, first_admin, None, None, p["id"],
                                              ceiling=[(INSTALLATION, set(policy.roles))])
            details = {"target": policy.domain, "policy": policy.digest, "version": policy.version,
                       "first_admin": first_admin, "grant": gid, "credential": cid}
            if decider:
                if not txn.get("principals", decider):
                    refuse("no such decider principal")
                details["decider_grant"] = self._new_grant(txn, decider, f"{INFRA}.decide.{policy.domain}",
                                                           INSTALLATION, p["id"])
            return (cid, token), details
        return self._admin(actor, "domain.register", op)

    # record constructors (inside a write transaction)

    def _new_principal(self, txn, kind, label, namespace, created_by, pid: Optional[str] = None) -> str:
        if kind not in KINDS:
            raise ValueError(f"kind {kind!r}: one of {KINDS}")
        label = names.check(label, "label", names.LABEL_MAX)
        pid = pid or ids.new_id(kind)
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
                        ceiling: List[Tuple[Scope, Set[str]]], cid: Optional[str] = None,
                        secret: Optional[str] = None) -> Tuple[str, str]:
        cid = cid or ids.new_id("credential")
        secret = secret or secrets.token_urlsafe(32)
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

        def op(txn, p, can, refuse):
            if not can.administer(home):
                refuse(f"may not create principals in {home}")
            pid = self._new_principal(txn, kind, label, namespace, p["id"])
            return pid, {"target": pid, "kind": kind, "namespace": namespace}
        return self._admin(actor, "principal.create", op)

    def rename_principal(self, actor: str, principal_id: str, label: str) -> None:
        label = names.check(label, "label", names.LABEL_MAX)

        def op(txn, p, can, refuse):
            q = txn.get("principals", principal_id) or refuse("no such principal")
            if not can.administer(self._home(q)):
                refuse("may not change this principal")
            if q["id"] != p["id"]:
                why = self._covers(txn, can, principal_id)
                if why:
                    refuse(why)
            txn.put("principals", principal_id, {**q, "label": label})
            return None, {"target": principal_id}
        self._admin(actor, "principal.rename", op)

    def set_status(self, actor: str, principal_id: str, status: str) -> None:
        """Disabling and re-enabling both need coverage of every grant the principal holds: one takes
        them away, the other restores them."""
        if status not in ("active", "disabled"):
            raise ValueError("status: active or disabled")

        def op(txn, p, can, refuse):
            q = txn.get("principals", principal_id) or refuse("no such principal")
            if not can.administer(self._home(q)):
                refuse("may not change this principal")
            why = self._covers(txn, can, principal_id)
            if why:
                refuse(("re-enabling" if status == "active" else "disabling") + ": " + why)
            txn.put("principals", principal_id, {**q, "status": status})
            return None, {"target": principal_id, "status": status}
        self._admin(actor, "principal.status", op, guard_last_admin=True)

    def issue_credential(self, actor: str, principal_id: str, scope: Optional[Scope] = None,
                         expires_in: Optional[float] = None) -> Tuple[str, str]:
        """A new credential for a principal - rotation is issue + revoke, the principal's id
        unchanged. Issuing one is acting as that principal: the actor must be able to grant
        everything the principal holds within the credential's scope; the credential's ceiling is
        what the actor can grant, now."""
        limit = scope or INSTALLATION
        if expires_in is not None and (not isinstance(expires_in, (int, float)) or isinstance(expires_in, bool)
                                       or not math.isfinite(expires_in) or expires_in <= 0):
            raise ValueError(f"expires_in {expires_in!r}: a finite number of seconds above 0, or None")

        def op(txn, p, can, refuse):
            q = txn.get("principals", principal_id) or refuse("no such principal")
            if not can.administer(self._home(q)):
                refuse("may not issue credentials for this principal")
            for g in self._grants_of(txn, principal_id):
                inside = Scope.from_dict(g["scope"]).intersect(limit)
                if inside is not None and not can.grant(g["role"], inside):
                    refuse(f"the credential would carry {g['role']} on {inside}")
            expires_at = self.clock() + expires_in if expires_in is not None else None
            cid, token = self._new_credential(txn, principal_id, scope, expires_at, p["id"], ceiling=can.ceiling)
            return (cid, token), {"target": principal_id, "credential": cid, "scope": limit.to_dict(),
                                  "expires_at": expires_at}
        return self._admin(actor, "credential.issue", op)

    def revoke_credential(self, actor: str, credential_id: str, even_if_last: bool = False) -> None:
        """Revoke a credential: one's own always (even the last infrastructure administrator's, but
        only with even_if_last=True - explicit); another principal's only with coverage of all its
        grants."""
        def op(txn, p, can, refuse):
            c = txn.get("credentials", credential_id) or refuse("no such credential")
            q = txn.get("principals", c["principal_id"])
            own = c["principal_id"] == p["id"]
            if not own:
                if not can.administer(self._home(q)):
                    refuse("may not revoke this credential")
                why = self._covers(txn, can, c["principal_id"])
                if why:
                    refuse(why)
            if c.get("revoked_at") is None:
                txn.put("credentials", credential_id, {**c, "revoked_at": self.clock(), "revoked_by": p["id"]})
            return None, {"target": c["principal_id"], "credential": credential_id,
                          "explicit_last": own and even_if_last}
        self._admin(actor, "credential.revoke", op, guard_last_admin=True)

    def create_group(self, actor: str, name: str, namespace: Optional[str] = None) -> str:
        """Group names are unique per namespace in NFC: one equal after normalization - also one
        stored before 0.1.4 in another form - is refused, naming it. Checked inside the
        transaction, which a concurrent write makes run again against the new state."""
        home = Scope(namespace=namespace) if namespace else INSTALLATION
        name = names.check(name, "group name", names.GROUP_NAME_MAX)

        def op(txn, p, can, refuse):
            if not can.administer(home):
                refuse(f"may not create groups in {home}")
            key = f"group_name:{namespace or ''}:{name}"
            same = sorted(g["id"] for g in txn.all("groups").values()
                          if g.get("namespace") == namespace and names.key(g["name"]) == name)
            if same or txn.members(key):
                existing = txn.get("groups", same[0]) if same else None
                raise ValueError(f"group {name!r} exists in {home}" + (
                    f": {existing['id']} {existing['name']!r} (equal after NFC normalization)" if existing else ""))
            gid = ids.new_id("group")
            txn.put("groups", gid, {"id": gid, "name": name, "namespace": namespace, "created_at": self.clock(),
                                    "created_by": p["id"]})
            txn.index_add(key, gid)
            return gid, {"target": gid, "name": name, "namespace": namespace}
        return self._admin(actor, "group.create", op)

    def _group_grants_covered(self, txn, can, refuse, group_id: str, verb: str) -> None:
        for gr in (txn.get("grants", x) for x in txn.members(f"grants_of:{group_id}")):
            if gr and not can.grant(gr["role"], Scope.from_dict(gr["scope"])):
                refuse(f"{verb} would {'confer' if verb == 'membership' else 'take away'} {gr['role']} on "
                       f"{Scope.from_dict(gr['scope'])}")

    def add_member(self, actor: str, group_id: str, principal_id: str) -> None:
        """Joining a group confers its grants: the actor must be able to grant every one."""
        def op(txn, p, can, refuse):
            g = txn.get("groups", group_id) or refuse("no such group")
            if not txn.get("principals", principal_id):
                refuse("no such principal")
            if not can.administer(self._home(g)):
                refuse("may not change this group")
            self._group_grants_covered(txn, can, refuse, group_id, "membership")
            txn.index_add(f"member_of:{principal_id}", group_id)
            txn.index_add(f"members:{group_id}", principal_id)
            return None, {"target": group_id, "principal": principal_id}
        self._admin(actor, "group.add_member", op)

    def remove_member(self, actor: str, group_id: str, principal_id: str) -> None:
        """Leaving a group takes its grants away: the actor must be able to grant every one (an
        application's administrator cannot strip infrastructure authority this way)."""
        def op(txn, p, can, refuse):
            g = txn.get("groups", group_id) or refuse("no such group")
            if not can.administer(self._home(g)):
                refuse("may not change this group")
            self._group_grants_covered(txn, can, refuse, group_id, "removal")
            txn.index_remove(f"member_of:{principal_id}", group_id)
            txn.index_remove(f"members:{group_id}", principal_id)
            return None, {"target": group_id, "principal": principal_id}
        self._admin(actor, "group.remove_member", op, guard_last_admin=True)

    def grant(self, actor: str, subject: str, role: str, scope: Scope) -> str:
        def op(txn, p, can, refuse):
            s = txn.get("principals", subject) or txn.get("groups", subject)
            if not s:
                refuse("no such principal or group")
            if not can.grant(role, scope):
                refuse(f"may not grant {role} on {scope}")
            if s.get("status") == "disabled":
                refuse("the principal is disabled")
            gid = self._new_grant(txn, subject, role, scope, p["id"])
            return gid, {"target": subject, "grant": gid, "role": role, "scope": scope.to_dict()}
        return self._admin(actor, "grant.create", op)

    def revoke_grant(self, actor: str, grant_id: str) -> None:
        def op(txn, p, can, refuse):
            g = txn.get("grants", grant_id) or refuse("no such grant")
            if not can.grant(g["role"], Scope.from_dict(g["scope"])):
                refuse(f"may not revoke {g['role']} on {Scope.from_dict(g['scope'])}")
            txn.delete("grants", grant_id)
            txn.index_remove(f"grants_of:{g['subject']}", grant_id)
            return None, {"target": g["subject"], "grant": grant_id, "role": g["role"], "scope": g["scope"]}
        self._admin(actor, "grant.revoke", op, guard_last_admin=True)

    def new_generation(self, actor: str) -> str:
        """After restoring or copying a backup of the same authority: a new generation before it
        serves, so decisions made after the restore cannot share an identity with decisions made
        before it. Infrastructure administrators only."""
        def op(txn, p, can, refuse):
            if not can.administer_infra(INSTALLATION):
                refuse("infrastructure administrators (grundwerk.admin) only")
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

        def begin(txn, p, can, refuse):
            if not can.administer_infra(INSTALLATION):
                refuse("migrations are for infrastructure administrators (grundwerk.admin)")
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

            def record(txn, p, can, refuse):
                st = {**txn.meta()["migration"], "backup": {"path": backup_path, "verified": checked["level"]}}
                txn.set_meta("migration", st)
                return st, {"target": self.authority_id, "backup": st["backup"]}
            state = self._admin(actor, "store.migration.backup", record, migration=True)
        for version in range(state["at"], state["to"]):
            step = migrations.STEPS[version]

            def run_step(txn, p, can, refuse, version=version, step=step):
                step(txn)
                st = {**txn.meta()["migration"], "at": version + 1}
                txn.set_meta("migration", st)
                txn.set_meta("schema", version + 1)
                return st, {"target": self.authority_id, "from": version, "to": version + 1}
            state = self._admin(actor, "store.migration.step", run_step, migration=True)

        def finish(txn, p, can, refuse):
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
        def read(txn, p, can, refuse):
            q = txn.get("principals", principal_id) or refuse("no such principal")
            if q["id"] != p["id"] and not can.administer(self._home(q)):
                refuse("may not read this principal")
            return hashing.digest("grundwerk:principal:v1", {"authority_id": self.authority_id, **self._public(q)})
        return self._reader(actor, read)

    # ------------------------------------------------------------ listing, filtered by what the reader administers

    def _visible(self, txn, p, can, record: Dict) -> bool:
        """A principal or group is visible to its administrators (any domain) and a principal to itself."""
        return record.get("id") == p["id"] or can.administer(self._home(record))

    def _grant_visible(self, txn, p, can, g: Dict) -> bool:
        subject = txn.get("principals", g["subject"]) or txn.get("groups", g["subject"]) or {}
        own = g["subject"] == p["id"] or g["subject"] in txn.members(f"member_of:{p['id']}")
        return own or (self._visible(txn, p, can, subject) and can.administer(Scope.from_dict(g["scope"])))

    @staticmethod
    def _credential_public(c: Dict) -> Dict:
        return {k: v for k, v in c.items() if k != "verifier"}

    def authority_info(self, actor: str) -> Dict:
        """The authority's identity, schema and registered policies - for any authenticated principal."""
        def read(txn, p, can, refuse):
            meta = txn.meta()
            return {**self._store_identity(txn), "schema": meta.get("schema"),
                    "policies": {d: {"version": pol.version, "digest": pol.digest}
                                 for d, pol in sorted(self._policies(txn).items())},
                    "principal": {"authority_id": self.authority_id, "id": p["id"], "kind": p["kind"]}}
        return self._reader(actor, read)

    def list_principals(self, actor: str) -> List[Dict]:
        def read(txn, p, can, refuse):
            return sorted((self._public(q) for q in txn.all("principals").values()
                           if self._visible(txn, p, can, q)), key=lambda x: x["id"])
        return self._reader(actor, read)

    def get_principal(self, actor: str, principal_id: str) -> Dict:
        """A principal with its groups, its grants and its credentials' metadata - as far as visible."""
        def read(txn, p, can, refuse):
            q = txn.get("principals", principal_id)
            if not q or not self._visible(txn, p, can, q):
                refuse("no such principal visible to you")
            groups = sorted(txn.members(f"member_of:{principal_id}"))
            return {**self._public(q),
                    "groups": [g for g in groups if self._visible(txn, p, can, txn.get("groups", g) or {})],
                    "grants": sorted((g for g in (txn.get("grants", x) for x in txn.members(f"grants_of:{principal_id}"))
                                      if g and self._grant_visible(txn, p, can, g)), key=lambda x: x["id"]),
                    "credentials": sorted((self._credential_public(c) for c in
                                           (txn.get("credentials", x) for x in txn.members(f"credentials_of:{principal_id}"))
                                           if c), key=lambda x: x["id"])}
        return self._reader(actor, read)

    def list_groups(self, actor: str) -> List[Dict]:
        def read(txn, p, can, refuse):
            return sorted(({**g, "members": sorted(txn.members(f"members:{gid}"))}
                           for gid, g in txn.all("groups").items() if self._visible(txn, p, can, g)),
                          key=lambda x: x["id"])
        return self._reader(actor, read)

    def list_grants(self, actor: str, subject: Optional[str] = None) -> List[Dict]:
        def read(txn, p, can, refuse):
            grants = txn.all("grants").values()
            return sorted((g for g in grants if (subject is None or g["subject"] == subject)
                           and self._grant_visible(txn, p, can, g)), key=lambda x: x["id"])
        return self._reader(actor, read)

    def whoami_for(self, requester: str, credential: str) -> Optional[Dict]:
        """The public record behind someone's credential - for a service holding any decider role on
        the installation (what "logged in as" needs); None when the credential does not authenticate."""
        def tx(txn):
            self._held(txn)
            rcred, rp, why = self._authenticate(txn, requester)
            if not rp:
                raise NotAuthorized(self._seal(Decision("unauthenticated", why, {}, [], at=self.clock(),
                                                        store=self._store_identity(txn))))
            if not any(g["role"].startswith(f"{INFRA}.decide.") and g["usable_scope"] == INSTALLATION
                       for g in self._usable(txn, rcred, rp)):
                self._refuser(txn, rp)("only a decider service may look up someone else's credential")
            _, p, _ = self._authenticate(txn, credential)
            return self._public(p) if p else None
        return self.store.run(tx)

    def export(self, actor: str) -> Dict:
        """Everything except secrets (no verifiers, no tokens) - infrastructure administrators only."""
        def read(txn, p, can, refuse):
            if not can.administer_infra(INSTALLATION):
                refuse("the export is for infrastructure administrators (grundwerk.admin)")
            groups = txn.all("groups")
            return {
                "authority": self._store_identity(txn),
                "policies": {d: {"version": pol.version, "digest": pol.digest}
                             for d, pol in sorted(self._policies(txn).items())},
                "principals": sorted((self._public(p) for p in txn.all("principals").values()), key=lambda x: x["id"]),
                "groups": sorted(({**g, "members": sorted(txn.members(f"members:{gid}"))}
                                  for gid, g in groups.items()), key=lambda x: x["id"]),
                "grants": sorted(txn.all("grants").values(), key=lambda x: x["id"]),
                "credentials": sorted(({k: v for k, v in c.items() if k != "verifier"}
                                       for c in txn.all("credentials").values()), key=lambda x: x["id"]),
            }
        return self._reader(actor, read)

    def log(self, actor: str, since_revision: int = 0) -> List[Dict]:
        """The administrative log - infrastructure administrators only."""
        def read(txn, p, can, refuse):
            if not can.administer_infra(INSTALLATION):
                refuse("the log is for infrastructure administrators (grundwerk.admin)")
        self._reader(actor, read)
        return self.store.log_entries(since_revision)
