"""The Grundwerk client - what an application (Gleitzeit) uses to reach a Grundwerk service; sync
(`Client`) and async (`AsyncClient`), on httpx2 (decision 0009).

    with Client(socket="/home/x/.gleitzeit/grundwerk/data/api.sock", token=service_token) as gw:
        d = gw.decide(user_token, Scope(namespace="research"), {"gleitzeit.runner"})
        if d.allowed: ...

    async with AsyncClient(url="https://grundwerk.hospital.local", token=service_token,
                           verify="/etc/ssl/hospital-ca.pem") as gw:
        d = await gw.decide(...)

- **Transport**: a unix socket (local; plain HTTP there is fine - the socket is the boundary) or
  HTTPS (remote; plain `http://` refused). `verify`: True (the operating system's trust store -
  internal CAs installed there work), a CA file, or an ssl.SSLContext.
- **Errors fail closed**: 401/403 -> NotAuthorized (with the decision about the caller), 503 and any
  connection failure or timeout -> Unavailable, 400 -> ValueError, 409 -> Conflict. A decision is
  never "allowed" by default. No automatic retries: only the caller knows whether repeating an
  operation is safe.
- **Rollback detection**: the client remembers the highest revision it has seen per (store_id,
  generation); a decision naming a lower revision in the same generation means the store was rolled
  back (a restore or failover without a new generation) - RollbackDetected, not a decision to act on.
- **Answers are bounded** (0.1.7): at most `max_response_bytes` (16 MiB by default) are read - reading
  stops once over it - and nested at most MAX_RESPONSE_NESTING (32) deep, checked by a linear scan
  before any JSON parser runs. Over either, or a body that cannot be parsed: Unavailable whatever the
  status - never another exception. Only a body that was read keeps its status's mapping (a 401/403
  decision that contradicts its status: NotAuthorized with the "evidence rejected" placeholder).
- The caller's token goes in the Authorization header; a judged credential only in a request body."""
import threading
from typing import Any, Dict, Iterable, List, Optional, Union

import httpx2

from .authority import Decision, NotAuthorized
from .scope import Scope
from .store import Unavailable

DEFAULT_TIMEOUT = httpx2.Timeout(10.0, connect=3.0)
DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024      # export and log of a large authority are the big answers
MAX_RESPONSE_NESTING = 32                          # real answers are at most about 6 deep


class Conflict(ValueError):
    """409: a name or domain exists already."""


class RollbackDetected(Unavailable):
    """A decision from an older state of the same store generation - the store was rolled back."""


class _Answer:
    """A response read within the size bound: its status and the bytes read."""
    __slots__ = ("status_code", "content")

    def __init__(self, status_code: int, content: bytes):
        self.status_code, self.content = status_code, content


class _TooLarge(Exception):
    pass


def _declared_too_large(r, limit: int) -> bool:
    try:
        return int(r.headers.get("content-length", "0")) > limit
    except ValueError:
        return False


def _json(r) -> Any:
    """Bounded and strict (ValueError): the linear nesting scan first, then strict_loads; a
    RecursionError is a ValueError too."""
    from . import hashing
    return hashing.bounded_loads(r.content, MAX_RESPONSE_NESTING)


def _error_text(body: Any) -> str:
    """A 404's text from its parsed body (an object with "error"), else "not found"."""
    return str(body.get("error", "not found")) if isinstance(body, dict) else "not found"


def _body(r) -> Any:
    """A success response's body, strictly parsed (duplicate keys, NaN refused): a malformed answer is
    no answer - Unavailable, never a guess."""
    if r.status_code == 204 or not r.content:
        return None
    try:
        return _json(r)
    except (ValueError, RecursionError) as e:
        raise Unavailable(f"grundwerk: malformed response ({e})") from None


def _shaped(value: Any, kind: type, what: str) -> Any:
    """An administrative answer passed back to the caller: only its outer type is checked here (an
    object or a list) - not field by field (documented). Malformed: Unavailable, never another error."""
    if not isinstance(value, kind):
        raise Unavailable(f"grundwerk: malformed response - {what} not {'an object' if kind is dict else 'a list'}")
    return value


def _field(value: Any, name: str, what: str) -> str:
    """A string the client returns as an id (a created principal, group, grant; a generation)."""
    _shaped(value, dict, what)
    if not isinstance(value.get(name), str):
        raise Unavailable(f"grundwerk: malformed response - {what}.{name} missing or not a string")
    return value[name]


def _whoami(value: Any) -> Optional[Dict]:
    """whoami identifies someone - checked fully: {"principal": null or a public principal record}."""
    _shaped(value, dict, "whoami answer")
    if "principal" not in value:
        raise Unavailable("grundwerk: malformed response - whoami answer.principal missing")
    p = value["principal"]
    if p is None:
        return None
    why = _public_principal_problem(p)
    if why is not None:
        raise Unavailable(f"grundwerk: malformed response - {why}")
    return p


def _authority(value: Any) -> Dict:
    """The authority's identity and the caller's: checked fully; its policies only as an object."""
    why = _store_problem(value, "authority")
    if why is None:
        why = _principal_problem(value.get("principal"), "authority.principal")
    if why is None and not isinstance(value.get("policies"), dict):
        why = "authority.policies missing or not an object"
    if why is not None:
        raise Unavailable(f"grundwerk: malformed response - {why}")
    return value


def _decision(d: Dict) -> Decision:
    from . import hashing
    out = Decision(**{k: d.get(k) for k in Decision.__dataclass_fields__ if k in d})
    out.received = hashing.thaw(d)  # the whole body - fields this version does not know included -
    return out                      # a copy of its own, sharing nothing with the decision


_OUTCOMES = ("allowed", "denied", "unauthenticated", "unavailable")


def _is_str_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _is_int(v: Any) -> bool:
    """An integer as JSON gives it - never a bool (True is an int in Python), never converted."""
    return isinstance(v, int) and not isinstance(v, bool)


def _fields(obj: Any, name: str, strings=(), integers=()) -> Optional[str]:
    """Why `obj` is not an object with these fields of these types (None: it is). Fields not named
    are allowed - a newer server may add some (GW-015-GPT-01)."""
    if not isinstance(obj, dict):
        return f"{name} not an object"
    for f in strings:
        if not isinstance(obj.get(f), str):
            return f"{name}.{f} missing or not a string"
    for f in integers:
        if not _is_int(obj.get(f)):
            return f"{name}.{f} missing or not an integer"
    return None


def _principal_problem(p: Any, name: str = "principal") -> Optional[str]:
    """A principal reference in a decision: {authority_id, id, kind}."""
    return _fields(p, name, strings=("authority_id", "id", "kind"))


def _store_problem(st: Any, name: str = "store") -> Optional[str]:
    """A store identity: generation is an id (a string), revision the only integer."""
    return _fields(st, name, strings=("authority_id", "store_id", "generation"), integers=("revision",))


def _requester_problem(r: Any) -> Optional[str]:
    if not isinstance(r, dict):
        return "requester not an object"
    why = _principal_problem(r.get("principal"), "requester.principal")
    if why is not None:
        return why
    if not _is_str_list(r.get("matched_grants")):
        return "requester.matched_grants missing or not a list of strings"
    return None


def _public_principal_problem(p: Any) -> Optional[str]:
    """A principal's public record (whoami): it identifies someone - every field checked, all six keys
    present. authority_id is not part of it (0.1.x servers do not send it); when present it is a string."""
    why = _fields(p, "principal", strings=("id", "kind", "label", "status"))
    if why is not None:
        return why
    # every key a 0.1.x server emits (Authority._public) is required: a missing namespace is not an
    # unscoped identity (GW-016-GPT-01)
    if "namespace" not in p or (p["namespace"] is not None and not isinstance(p["namespace"], str)):
        return "principal.namespace missing or not a string or null"
    if isinstance(p.get("created_at"), bool) or not isinstance(p.get("created_at"), (int, float)):
        return "principal.created_at missing or not a number"
    if "authority_id" in p and not isinstance(p["authority_id"], str):
        return "principal.authority_id not a string"
    return None


def _malformed(d: Any) -> Optional[str]:
    """Why a body is not a decision (None: it has a decision's structure) - checked before a Decision
    is built from it, whatever its hash says: v4 hashes are not signatures (F2). Fields this version
    does not know are allowed; known ones must have their type."""
    if not isinstance(d, dict):
        return "not an object"
    if d.get("outcome") not in _OUTCOMES:
        return "outcome missing or not one of allowed, denied, unauthenticated, unavailable"
    if not isinstance(d.get("reason"), str):
        return "reason missing or not a string"
    if not isinstance(d.get("scope"), dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                         for k, v in d["scope"].items()):
        return "scope missing or not an object of strings"
    if not _is_str_list(d.get("roles_asked")):
        return "roles_asked missing or not a list of strings"
    for name in ("matched_grants", "matched_roles"):
        if name in d and not _is_str_list(d[name]):
            return f"{name} not a list of strings"
    if d.get("context") is not None and not isinstance(d["context"], dict):
        return "context not an object"
    # the nested known structures (GW-015-GPT-01): each optional - absent or null where an outcome
    # has none - but when present, complete and typed
    for name, problem in (("principal", _principal_problem), ("store", _store_problem),
                          ("requester", _requester_problem)):
        if d.get(name) is not None:
            why = problem(d[name])
            if why is not None:
                return why
    for name in ("domain", "policy_version", "policy_digest", "decision_hash", "nonce"):
        if d.get(name) is not None and not isinstance(d[name], str):
            return f"{name} not a string"
    if "at" in d and (isinstance(d["at"], bool) or not isinstance(d["at"], (int, float))):
        return "at not a number"
    return _outcome_problem(d)


def _outcome_problem(d: Dict) -> Optional[str]:
    """What each outcome must carry (OUT-F2) - what every server since 0.1.0 emits, for every hash
    version: allowed - a principal, a store identity, the matched grants and roles; denied - a principal
    and a store identity; unauthenticated - a store identity and no principal; unavailable - nothing
    required (a local check whose store failed has no store identity)."""
    outcome = d["outcome"]
    if outcome in ("allowed", "denied"):
        article = "an" if outcome == "allowed" else "a"
        if d.get("principal") is None:
            return f"{article} {outcome} decision without a principal"
        if d.get("store") is None:
            return f"{article} {outcome} decision without a store identity"
    if outcome == "allowed":
        for name in ("matched_grants", "matched_roles"):
            if not d.get(name):
                return f"an allowed decision without {name}"
    if outcome == "unauthenticated":
        if d.get("principal") is not None:
            return "an unauthenticated decision naming a principal"
        if d.get("store") is None:
            return "an unauthenticated decision without a store identity"
    return None


def _unbound(d: Any, expect) -> Optional[str]:
    """Why an answer is not the bound decision asked for (None: it is) - the request carried a
    context or nonce (I): a valid v4 hash, the context canonically equal (JCS), the nonce identical."""
    from . import hashing
    why = _malformed(d)
    if why is not None:
        return f"not a decision ({why})"
    if hashing.decision_hash_version(d.get("decision_hash")) != "v4":
        return "not a v4 decision"
    if "context" not in d or "nonce" not in d:
        return "context or nonce missing"
    if not hashing.verify_decision(d):
        return "the decision hash does not verify"
    import rfc8785
    context, nonce = expect
    if rfc8785.dumps(d["context"]) != rfc8785.dumps(context):
        return "the context is not the one sent"
    if d["nonce"] != nonce:
        return "the nonce is not the one sent"
    return None


def _evidence(d: Any, expect, outcome: str) -> Optional[Decision]:
    """A decision attached to an error: as received when it is valid evidence (for a bound request:
    bound), otherwise a placeholder that says so - no hash, nothing received - never a lookalike."""
    if d is None:
        return None
    why = _malformed(d) if expect is None else _unbound(d, expect)
    if why is not None and expect is None:
        return Decision(outcome, f"evidence rejected: not a decision ({why})", {}, [])
    if why is None and d["outcome"] != outcome:     # OUT-F3: 401 unauthenticated, 403 denied, 503 unavailable
        why = f"outcome {d['outcome']} does not match the HTTP status (expected {outcome})"
    if why is None:
        return _decision(d)
    return Decision(outcome, f"evidence rejected: {why}", {}, [])


def _scope(scope: Optional[Union[Scope, Dict]]) -> Dict:
    if scope is None:
        return {}
    return scope.to_dict() if isinstance(scope, Scope) else dict(scope)


class _Core:
    """Configuration, error mapping and rollback tracking shared by both clients."""

    def __init__(self, token: str, socket: Optional[str] = None, url: Optional[str] = None,
                 verify: Any = True, timeout: Any = DEFAULT_TIMEOUT,
                 max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES):
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes < 1:
            raise ValueError("max_response_bytes: a positive integer")
        self.max_response_bytes = max_response_bytes
        if bool(socket) == bool(url):
            raise ValueError("give either socket (local) or url (remote, https)")
        if url and not url.startswith("https://"):
            raise ValueError("a remote Grundwerk is reached over https only - plain http only over a unix socket")
        if isinstance(verify, str):                    # a CA file (an internal CA): its own context
            import ssl
            verify = ssl.create_default_context(cafile=verify)
        self.token = token
        self.base_url = url.rstrip("/") if url else "http://grundwerk"
        self.socket, self.verify, self.timeout = socket, verify, timeout
        self._transport_verify = verify
        self._seen: Dict[tuple, int] = {}
        self._lock = threading.Lock()

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def _raise(self, r, expect=None) -> None:
        """`expect`: (context, nonce) of a bound decision request - evidence in the error is checked."""
        if r.status_code < 400:
            return
        body = None
        if r.content:
            # an error body that cannot be read (invalid JSON, too deep; too large never got here) is
            # no answer: Unavailable whatever the status (GW-017-GPT-02) - the status alone is not
            # taken as a refusal, a conflict or a "not found"
            try:
                body = _json(r)
            except (ValueError, RecursionError) as e:
                raise Unavailable(f"grundwerk: unreadable answer to HTTP {r.status_code} ({e})") from None
        if r.status_code == 404:
            from .nodes import NotFound
            raise NotFound(_error_text(body))
        if not isinstance(body, dict):                 # no body, or a parsed one that is not an object:
            body = {"error": f"HTTP {r.status_code}"}  # the status's mapping, without a decision
        msg = body.get("error") or body.get("detail") or f"HTTP {r.status_code}"
        if r.status_code in (401, 403):
            outcome = "unauthenticated" if r.status_code == 401 else "denied"
            ev = _evidence(body.get("decision"), expect, outcome)
            raise NotAuthorized(ev if ev is not None else Decision(outcome, str(msg), {}, []))
        if r.status_code == 409:
            raise Conflict(msg)
        if r.status_code == 422 and expect is not None:
            # a bound request was checked here before sending: a server that refuses its form does not
            # take context and nonce (0.1.4 and earlier) - no bound decision, fail closed
            raise Unavailable(f"grundwerk: the server did not accept the bound request ({msg}) - "
                              f"context and nonce need Grundwerk 0.1.5 or later")
        if r.status_code in (400, 404, 422):
            raise ValueError(msg)
        e = Unavailable(f"grundwerk: {msg}")
        e.decision = _evidence(body.get("decision"), expect, "unavailable")
        raise e

    def _track(self, d: Decision) -> Decision:
        """Only a validated store identity reaches the comparison: called after _malformed, and checks
        again itself - a malformed one is Unavailable and leaves the tracked revisions unchanged."""
        st = d.store
        if st is None:
            return d
        why = _store_problem(st)
        if why is not None:
            raise Unavailable(f"grundwerk: malformed response - not a decision ({why})")
        key = (st["authority_id"], st["store_id"], st["generation"])
        revision = st["revision"]
        with self._lock:
            highest = self._seen.get(key, -1)
            if revision < highest:
                raise RollbackDetected(f"decision at revision {revision} after {highest} was seen in the same "
                                       f"generation {st['generation']} - the store was rolled back without a new "
                                       f"generation; refusing to act on it")
            self._seen[key] = revision
        return d

    @staticmethod
    def _decision_body(credential: str, scope, roles: Iterable[str], expect=None) -> Dict:
        body = {"credential": credential, "scope": _scope(scope), "roles": sorted(set(roles))}
        if expect is not None:                     # only a bound request sends the fields (a 0.1.4 server refuses them)
            body["context"], body["nonce"] = expect
        return body

    @staticmethod
    def _expect(context, nonce):
        """(context, nonce) checked locally under the v4 rules - a ValueError before anything is sent;
        None when neither is given (an unbound request, as before 0.1.5)."""
        from . import hashing
        if context is None and nonce is None:
            return None
        return hashing.check_context(context), hashing.check_nonce(nonce)

    def _bound(self, d: Any, expect) -> Decision:
        if expect is not None:
            why = _unbound(d, expect)
            if why is not None:
                raise Unavailable(f"grundwerk: the answer is not the bound decision asked for - {why}")
        why = _malformed(d)
        if why is not None:
            raise Unavailable(f"grundwerk: malformed response - not a decision ({why})")
        return self._track(_decision(d))


class Client(_Core):
    """Synchronous client."""

    def __init__(self, token: str, socket: Optional[str] = None, url: Optional[str] = None, verify: Any = True,
                 timeout: Any = DEFAULT_TIMEOUT, max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES):
        super().__init__(token, socket, url, verify, timeout, max_response_bytes)
        transport = httpx2.HTTPTransport(uds=socket) if socket else httpx2.HTTPTransport(verify=self._transport_verify)
        self._http = httpx2.Client(base_url=self.base_url, transport=transport, timeout=timeout)

    def close(self) -> None:
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _read(self, method: str, path: str, auth: bool, **kw) -> _Answer:
        """The response, read up to max_response_bytes - reading stops once over it (Unavailable)."""
        limit = self.max_response_bytes
        req = self._http.build_request(method, path, headers=self._headers() if auth else {}, **kw)
        r = self._http.send(req, stream=True)
        try:
            if _declared_too_large(r, limit):
                raise _TooLarge
            data = bytearray()
            for chunk in r.iter_bytes():
                data += chunk
                if len(data) > limit:
                    raise _TooLarge
            return _Answer(r.status_code, bytes(data))
        finally:
            r.close()

    def _call(self, method: str, path: str, auth: bool = True, expect=None, **kw) -> Any:
        try:
            r = self._read(method, path, auth, **kw)
        except httpx2.HTTPError as e:
            raise Unavailable(f"grundwerk unreachable: {type(e).__name__}: {e}") from e
        except _TooLarge:
            raise Unavailable(f"grundwerk: answer larger than {self.max_response_bytes} bytes") from None
        self._raise(r, expect)
        return _body(r)

    # decisions
    def decide(self, credential: str, scope, roles: Iterable[str], context=None, nonce: Optional[str] = None) -> Decision:
        """A decision about `credential`. With `context` and/or `nonce` (v4 rules) the answer is accepted
        only as the bound decision asked for - otherwise Unavailable, never an unbound decision."""
        expect = self._expect(context, nonce)
        return self._bound(self._call("POST", "/v1/decisions", expect=expect,
                                      json=self._decision_body(credential, scope, roles, expect)), expect)

    def whoami(self, credential: str) -> Optional[Dict]:
        return _whoami(self._call("POST", "/v1/whoami", json={"credential": credential}))

    # information
    def health(self) -> Dict:
        return _shaped(self._call("GET", "/v1/health", auth=False), dict, "health answer")

    def authority(self) -> Dict:
        return _authority(_shaped(self._call("GET", "/v1/authority"), dict, "authority"))

    # user management
    def principals(self) -> List[Dict]:
        return _shaped(self._call("GET", "/v1/principals"), list, "principals")

    def principal(self, principal_id: str) -> Dict:
        return _shaped(self._call("GET", f"/v1/principals/{principal_id}"), dict, "principal")

    def create_principal(self, kind: str, label: str, namespace: Optional[str] = None) -> str:
        return _field(self._call("POST", "/v1/principals", json={"kind": kind, "label": label, "namespace": namespace}),
                      "id", "created principal")

    def change_principal(self, principal_id: str, label: Optional[str] = None, status: Optional[str] = None) -> Dict:
        body = {k: v for k, v in (("label", label), ("status", status)) if v is not None}
        return _shaped(self._call("PATCH", f"/v1/principals/{principal_id}", json=body), dict, "principal")

    def issue_credential(self, principal_id: str, scope=None, expires_in: Optional[float] = None) -> Dict:
        return _shaped(self._call("POST", "/v1/credentials", json={"principal": principal_id,
                                                                   "scope": _scope(scope) if scope else None,
                                                                   "expires_in": expires_in}), dict, "credential")

    def revoke_credential(self, credential_id: str, even_if_last: bool = False) -> None:
        self._call("DELETE", f"/v1/credentials/{credential_id}", params={"even_if_last": str(even_if_last).lower()})

    def groups(self) -> List[Dict]:
        return _shaped(self._call("GET", "/v1/groups"), list, "groups")

    def create_group(self, name: str, namespace: Optional[str] = None) -> str:
        return _field(self._call("POST", "/v1/groups", json={"name": name, "namespace": namespace}), "id", "created group")

    def add_member(self, group_id: str, principal_id: str) -> None:
        self._call("POST", f"/v1/groups/{group_id}/members", json={"principal": principal_id})

    def remove_member(self, group_id: str, principal_id: str) -> None:
        self._call("DELETE", f"/v1/groups/{group_id}/members/{principal_id}")

    def grants(self, subject: Optional[str] = None) -> List[Dict]:
        return _shaped(self._call("GET", "/v1/grants", params={"subject": subject} if subject else None), list, "grants")

    def grant(self, subject: str, role: str, scope=None) -> str:
        return _field(self._call("POST", "/v1/grants", json={"subject": subject, "role": role, "scope": _scope(scope)}),
                      "id", "created grant")

    def revoke_grant(self, grant_id: str) -> None:
        self._call("DELETE", f"/v1/grants/{grant_id}")

    def register_domain(self, policy: Dict, first_admin: str, decider: Optional[str] = None) -> Dict:
        return _shaped(self._call("POST", "/v1/domains", json={"policy": policy, "first_admin": first_admin,
                                                            "decider": decider}), dict, "domain")

    # nodes: administration and discovery
    def create_enrollment(self, label: str, expires_in: float = 900.0, reenroll_node: Optional[str] = None,
                          url: Optional[str] = None) -> Dict:
        return _shaped(self._call("POST", "/v1/nodes/enrollments", json={"label": label, "expires_in": expires_in,
                                                                         "reenroll_node": reenroll_node, "url": url}),
                       dict, "enrollment")

    def nodes(self) -> List[Dict]:
        return _shaped(self._call("GET", "/v1/nodes"), list, "nodes")

    def node(self, node_id: str) -> Dict:
        return _shaped(self._call("GET", f"/v1/nodes/{node_id}"), dict, "node")

    def change_node(self, node_id: str, status: str) -> Dict:
        return _shaped(self._call("PATCH", f"/v1/nodes/{node_id}", json={"status": status}), dict, "node")

    def resources(self, kind: Optional[str] = None) -> List[Dict]:
        return _shaped(self._call("GET", "/v1/resources", params={"kind": kind} if kind else None), list, "resources")

    # infrastructure
    def new_generation(self) -> str:
        return _field(self._call("POST", "/v1/generation"), "generation", "generation answer")

    def export(self) -> Dict:
        return _shaped(self._call("GET", "/v1/export"), dict, "export")

    def log(self, since_revision: int = 0) -> List[Dict]:
        return _shaped(self._call("GET", "/v1/log", params={"since_revision": since_revision}), list, "log")


class AsyncClient(_Core):
    """Asynchronous client - the same methods, awaited."""

    def __init__(self, token: str, socket: Optional[str] = None, url: Optional[str] = None, verify: Any = True,
                 timeout: Any = DEFAULT_TIMEOUT, max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES):
        super().__init__(token, socket, url, verify, timeout, max_response_bytes)
        transport = (httpx2.AsyncHTTPTransport(uds=socket) if socket
                     else httpx2.AsyncHTTPTransport(verify=self._transport_verify))
        self._http = httpx2.AsyncClient(base_url=self.base_url, transport=transport, timeout=timeout)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.aclose()

    async def _read(self, method: str, path: str, auth: bool, **kw) -> _Answer:
        limit = self.max_response_bytes
        req = self._http.build_request(method, path, headers=self._headers() if auth else {}, **kw)
        r = await self._http.send(req, stream=True)
        try:
            if _declared_too_large(r, limit):
                raise _TooLarge
            data = bytearray()
            async for chunk in r.aiter_bytes():
                data += chunk
                if len(data) > limit:
                    raise _TooLarge
            return _Answer(r.status_code, bytes(data))
        finally:
            await r.aclose()

    async def _call(self, method: str, path: str, auth: bool = True, expect=None, **kw) -> Any:
        try:
            r = await self._read(method, path, auth, **kw)
        except httpx2.HTTPError as e:
            raise Unavailable(f"grundwerk unreachable: {type(e).__name__}: {e}") from e
        except _TooLarge:
            raise Unavailable(f"grundwerk: answer larger than {self.max_response_bytes} bytes") from None
        self._raise(r, expect)
        return _body(r)

    async def decide(self, credential: str, scope, roles: Iterable[str], context=None,
                     nonce: Optional[str] = None) -> Decision:
        expect = self._expect(context, nonce)
        return self._bound(await self._call("POST", "/v1/decisions", expect=expect,
                                            json=self._decision_body(credential, scope, roles, expect)), expect)

    async def whoami(self, credential: str) -> Optional[Dict]:
        return _whoami(await self._call("POST", "/v1/whoami", json={"credential": credential}))

    async def health(self) -> Dict:
        return _shaped(await self._call("GET", "/v1/health", auth=False), dict, "health answer")

    async def authority(self) -> Dict:
        return _authority(_shaped(await self._call("GET", "/v1/authority"), dict, "authority"))

    async def principals(self) -> List[Dict]:
        return _shaped(await self._call("GET", "/v1/principals"), list, "principals")

    async def principal(self, principal_id: str) -> Dict:
        return _shaped(await self._call("GET", f"/v1/principals/{principal_id}"), dict, "principal")

    async def create_principal(self, kind: str, label: str, namespace: Optional[str] = None) -> str:
        return _field(await self._call("POST", "/v1/principals",
                                       json={"kind": kind, "label": label, "namespace": namespace}), "id", "created principal")

    async def change_principal(self, principal_id: str, label: Optional[str] = None,
                               status: Optional[str] = None) -> Dict:
        body = {k: v for k, v in (("label", label), ("status", status)) if v is not None}
        return _shaped(await self._call("PATCH", f"/v1/principals/{principal_id}", json=body), dict, "principal")

    async def issue_credential(self, principal_id: str, scope=None, expires_in: Optional[float] = None) -> Dict:
        return _shaped(await self._call("POST", "/v1/credentials", json={"principal": principal_id,
                                                                         "scope": _scope(scope) if scope else None,
                                                                         "expires_in": expires_in}), dict, "credential")

    async def revoke_credential(self, credential_id: str, even_if_last: bool = False) -> None:
        await self._call("DELETE", f"/v1/credentials/{credential_id}",
                         params={"even_if_last": str(even_if_last).lower()})

    async def groups(self) -> List[Dict]:
        return _shaped(await self._call("GET", "/v1/groups"), list, "groups")

    async def create_group(self, name: str, namespace: Optional[str] = None) -> str:
        return _field(await self._call("POST", "/v1/groups", json={"name": name, "namespace": namespace}), "id", "created group")

    async def add_member(self, group_id: str, principal_id: str) -> None:
        await self._call("POST", f"/v1/groups/{group_id}/members", json={"principal": principal_id})

    async def remove_member(self, group_id: str, principal_id: str) -> None:
        await self._call("DELETE", f"/v1/groups/{group_id}/members/{principal_id}")

    async def grants(self, subject: Optional[str] = None) -> List[Dict]:
        return _shaped(await self._call("GET", "/v1/grants", params={"subject": subject} if subject else None), list, "grants")

    async def grant(self, subject: str, role: str, scope=None) -> str:
        return _field(await self._call("POST", "/v1/grants",
                                       json={"subject": subject, "role": role, "scope": _scope(scope)}), "id", "created grant")

    async def revoke_grant(self, grant_id: str) -> None:
        await self._call("DELETE", f"/v1/grants/{grant_id}")

    async def register_domain(self, policy: Dict, first_admin: str, decider: Optional[str] = None) -> Dict:
        return _shaped(await self._call("POST", "/v1/domains",
                                        json={"policy": policy, "first_admin": first_admin, "decider": decider}),
                       dict, "domain")

    async def create_enrollment(self, label: str, expires_in: float = 900.0, reenroll_node: Optional[str] = None,
                                url: Optional[str] = None) -> Dict:
        return _shaped(await self._call("POST", "/v1/nodes/enrollments", json={"label": label, "expires_in": expires_in,
                                                                               "reenroll_node": reenroll_node, "url": url}),
                       dict, "enrollment")

    async def nodes(self) -> List[Dict]:
        return _shaped(await self._call("GET", "/v1/nodes"), list, "nodes")

    async def node(self, node_id: str) -> Dict:
        return _shaped(await self._call("GET", f"/v1/nodes/{node_id}"), dict, "node")

    async def change_node(self, node_id: str, status: str) -> Dict:
        return _shaped(await self._call("PATCH", f"/v1/nodes/{node_id}", json={"status": status}), dict, "node")

    async def resources(self, kind: Optional[str] = None) -> List[Dict]:
        return _shaped(await self._call("GET", "/v1/resources", params={"kind": kind} if kind else None), list, "resources")

    async def new_generation(self) -> str:
        return _field(await self._call("POST", "/v1/generation"), "generation", "generation answer")

    async def export(self) -> Dict:
        return _shaped(await self._call("GET", "/v1/export"), dict, "export")

    async def log(self, since_revision: int = 0) -> List[Dict]:
        return _shaped(await self._call("GET", "/v1/log", params={"since_revision": since_revision}), list, "log")
