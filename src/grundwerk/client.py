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
- The caller's token goes in the Authorization header; a judged credential only in a request body."""
import threading
from typing import Any, Dict, Iterable, List, Optional, Union

import httpx2

from .authority import Decision, NotAuthorized
from .scope import Scope
from .store import Unavailable

DEFAULT_TIMEOUT = httpx2.Timeout(10.0, connect=3.0)


class Conflict(ValueError):
    """409: a name or domain exists already."""


class RollbackDetected(Unavailable):
    """A decision from an older state of the same store generation - the store was rolled back."""


def _json(r) -> Any:
    from . import hashing
    return hashing.strict_loads(r.content)


def _error_text(r) -> str:
    try:
        body = _json(r) if r.content else {}
        return str(body.get("error", "not found")) if isinstance(body, dict) else "not found"
    except ValueError:
        return "not found"


def _body(r) -> Any:
    """A success response's body, strictly parsed (duplicate keys, NaN refused): a malformed answer is
    no answer - Unavailable, never a guess."""
    if r.status_code == 204 or not r.content:
        return None
    try:
        return _json(r)
    except ValueError as e:
        raise Unavailable(f"grundwerk: malformed response ({e})") from None


def _decision(d: Dict) -> Decision:
    from . import hashing
    out = Decision(**{k: d.get(k) for k in Decision.__dataclass_fields__ if k in d})
    out.received = hashing.thaw(d)  # the whole body - fields this version does not know included -
    return out                      # a copy of its own, sharing nothing with the decision


_OUTCOMES = ("allowed", "denied", "unauthenticated", "unavailable")


def _is_str_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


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
    for name in ("principal", "store", "requester", "context"):
        if d.get(name) is not None and not isinstance(d[name], dict):
            return f"{name} not an object"
    for name in ("domain", "policy_version", "policy_digest", "decision_hash", "nonce"):
        if d.get(name) is not None and not isinstance(d[name], str):
            return f"{name} not a string"
    if "at" in d and (isinstance(d["at"], bool) or not isinstance(d["at"], (int, float))):
        return "at not a number"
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
                 verify: Any = True, timeout: Any = DEFAULT_TIMEOUT):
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
        if r.status_code == 404:
            from .nodes import NotFound
            raise NotFound(_error_text(r))
        try:
            body = _json(r)
        except ValueError:
            body = None
        if not isinstance(body, dict):                 # malformed: still a refusal or a failure, never a pass
            body = {"error": f"HTTP {r.status_code} (malformed response)"}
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
        st = d.store or {}
        if not st.get("store_id") or st.get("revision") is None:
            return d
        key = (st.get("authority_id"), st["store_id"], st.get("generation"))
        with self._lock:
            highest = self._seen.get(key, -1)
            if st["revision"] < highest:
                raise RollbackDetected(f"decision at revision {st['revision']} after {highest} was seen in the same "
                                       f"generation {st.get('generation')} - the store was rolled back without a new "
                                       f"generation; refusing to act on it")
            self._seen[key] = st["revision"]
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
                 timeout: Any = DEFAULT_TIMEOUT):
        super().__init__(token, socket, url, verify, timeout)
        transport = httpx2.HTTPTransport(uds=socket) if socket else httpx2.HTTPTransport(verify=self._transport_verify)
        self._http = httpx2.Client(base_url=self.base_url, transport=transport, timeout=timeout)

    def close(self) -> None:
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _call(self, method: str, path: str, auth: bool = True, expect=None, **kw) -> Any:
        try:
            r = self._http.request(method, path, headers=self._headers() if auth else {}, **kw)
        except httpx2.HTTPError as e:
            raise Unavailable(f"grundwerk unreachable: {type(e).__name__}: {e}") from e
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
        return self._call("POST", "/v1/whoami", json={"credential": credential})["principal"]

    # information
    def health(self) -> Dict:
        return self._call("GET", "/v1/health", auth=False)

    def authority(self) -> Dict:
        return self._call("GET", "/v1/authority")

    # user management
    def principals(self) -> List[Dict]:
        return self._call("GET", "/v1/principals")

    def principal(self, principal_id: str) -> Dict:
        return self._call("GET", f"/v1/principals/{principal_id}")

    def create_principal(self, kind: str, label: str, namespace: Optional[str] = None) -> str:
        return self._call("POST", "/v1/principals", json={"kind": kind, "label": label, "namespace": namespace})["id"]

    def change_principal(self, principal_id: str, label: Optional[str] = None, status: Optional[str] = None) -> Dict:
        body = {k: v for k, v in (("label", label), ("status", status)) if v is not None}
        return self._call("PATCH", f"/v1/principals/{principal_id}", json=body)

    def issue_credential(self, principal_id: str, scope=None, expires_in: Optional[float] = None) -> Dict:
        return self._call("POST", "/v1/credentials", json={"principal": principal_id,
                                                           "scope": _scope(scope) if scope else None,
                                                           "expires_in": expires_in})

    def revoke_credential(self, credential_id: str, even_if_last: bool = False) -> None:
        self._call("DELETE", f"/v1/credentials/{credential_id}", params={"even_if_last": str(even_if_last).lower()})

    def groups(self) -> List[Dict]:
        return self._call("GET", "/v1/groups")

    def create_group(self, name: str, namespace: Optional[str] = None) -> str:
        return self._call("POST", "/v1/groups", json={"name": name, "namespace": namespace})["id"]

    def add_member(self, group_id: str, principal_id: str) -> None:
        self._call("POST", f"/v1/groups/{group_id}/members", json={"principal": principal_id})

    def remove_member(self, group_id: str, principal_id: str) -> None:
        self._call("DELETE", f"/v1/groups/{group_id}/members/{principal_id}")

    def grants(self, subject: Optional[str] = None) -> List[Dict]:
        return self._call("GET", "/v1/grants", params={"subject": subject} if subject else None)

    def grant(self, subject: str, role: str, scope=None) -> str:
        return self._call("POST", "/v1/grants", json={"subject": subject, "role": role, "scope": _scope(scope)})["id"]

    def revoke_grant(self, grant_id: str) -> None:
        self._call("DELETE", f"/v1/grants/{grant_id}")

    def register_domain(self, policy: Dict, first_admin: str, decider: Optional[str] = None) -> Dict:
        return self._call("POST", "/v1/domains", json={"policy": policy, "first_admin": first_admin, "decider": decider})

    # nodes: administration and discovery
    def create_enrollment(self, label: str, expires_in: float = 900.0, reenroll_node: Optional[str] = None,
                          url: Optional[str] = None) -> Dict:
        return self._call("POST", "/v1/nodes/enrollments", json={"label": label, "expires_in": expires_in,
                                                                 "reenroll_node": reenroll_node, "url": url})

    def nodes(self) -> List[Dict]:
        return self._call("GET", "/v1/nodes")

    def node(self, node_id: str) -> Dict:
        return self._call("GET", f"/v1/nodes/{node_id}")

    def change_node(self, node_id: str, status: str) -> Dict:
        return self._call("PATCH", f"/v1/nodes/{node_id}", json={"status": status})

    def resources(self, kind: Optional[str] = None) -> List[Dict]:
        return self._call("GET", "/v1/resources", params={"kind": kind} if kind else None)

    # infrastructure
    def new_generation(self) -> str:
        return self._call("POST", "/v1/generation")["generation"]

    def export(self) -> Dict:
        return self._call("GET", "/v1/export")

    def log(self, since_revision: int = 0) -> List[Dict]:
        return self._call("GET", "/v1/log", params={"since_revision": since_revision})


class AsyncClient(_Core):
    """Asynchronous client - the same methods, awaited."""

    def __init__(self, token: str, socket: Optional[str] = None, url: Optional[str] = None, verify: Any = True,
                 timeout: Any = DEFAULT_TIMEOUT):
        super().__init__(token, socket, url, verify, timeout)
        transport = (httpx2.AsyncHTTPTransport(uds=socket) if socket
                     else httpx2.AsyncHTTPTransport(verify=self._transport_verify))
        self._http = httpx2.AsyncClient(base_url=self.base_url, transport=transport, timeout=timeout)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.aclose()

    async def _call(self, method: str, path: str, auth: bool = True, expect=None, **kw) -> Any:
        try:
            r = await self._http.request(method, path, headers=self._headers() if auth else {}, **kw)
        except httpx2.HTTPError as e:
            raise Unavailable(f"grundwerk unreachable: {type(e).__name__}: {e}") from e
        self._raise(r, expect)
        return _body(r)

    async def decide(self, credential: str, scope, roles: Iterable[str], context=None,
                     nonce: Optional[str] = None) -> Decision:
        expect = self._expect(context, nonce)
        return self._bound(await self._call("POST", "/v1/decisions", expect=expect,
                                            json=self._decision_body(credential, scope, roles, expect)), expect)

    async def whoami(self, credential: str) -> Optional[Dict]:
        return (await self._call("POST", "/v1/whoami", json={"credential": credential}))["principal"]

    async def health(self) -> Dict:
        return await self._call("GET", "/v1/health", auth=False)

    async def authority(self) -> Dict:
        return await self._call("GET", "/v1/authority")

    async def principals(self) -> List[Dict]:
        return await self._call("GET", "/v1/principals")

    async def principal(self, principal_id: str) -> Dict:
        return await self._call("GET", f"/v1/principals/{principal_id}")

    async def create_principal(self, kind: str, label: str, namespace: Optional[str] = None) -> str:
        return (await self._call("POST", "/v1/principals",
                                 json={"kind": kind, "label": label, "namespace": namespace}))["id"]

    async def change_principal(self, principal_id: str, label: Optional[str] = None,
                               status: Optional[str] = None) -> Dict:
        body = {k: v for k, v in (("label", label), ("status", status)) if v is not None}
        return await self._call("PATCH", f"/v1/principals/{principal_id}", json=body)

    async def issue_credential(self, principal_id: str, scope=None, expires_in: Optional[float] = None) -> Dict:
        return await self._call("POST", "/v1/credentials", json={"principal": principal_id,
                                                                 "scope": _scope(scope) if scope else None,
                                                                 "expires_in": expires_in})

    async def revoke_credential(self, credential_id: str, even_if_last: bool = False) -> None:
        await self._call("DELETE", f"/v1/credentials/{credential_id}",
                         params={"even_if_last": str(even_if_last).lower()})

    async def groups(self) -> List[Dict]:
        return await self._call("GET", "/v1/groups")

    async def create_group(self, name: str, namespace: Optional[str] = None) -> str:
        return (await self._call("POST", "/v1/groups", json={"name": name, "namespace": namespace}))["id"]

    async def add_member(self, group_id: str, principal_id: str) -> None:
        await self._call("POST", f"/v1/groups/{group_id}/members", json={"principal": principal_id})

    async def remove_member(self, group_id: str, principal_id: str) -> None:
        await self._call("DELETE", f"/v1/groups/{group_id}/members/{principal_id}")

    async def grants(self, subject: Optional[str] = None) -> List[Dict]:
        return await self._call("GET", "/v1/grants", params={"subject": subject} if subject else None)

    async def grant(self, subject: str, role: str, scope=None) -> str:
        return (await self._call("POST", "/v1/grants",
                                 json={"subject": subject, "role": role, "scope": _scope(scope)}))["id"]

    async def revoke_grant(self, grant_id: str) -> None:
        await self._call("DELETE", f"/v1/grants/{grant_id}")

    async def register_domain(self, policy: Dict, first_admin: str, decider: Optional[str] = None) -> Dict:
        return await self._call("POST", "/v1/domains",
                                json={"policy": policy, "first_admin": first_admin, "decider": decider})

    async def create_enrollment(self, label: str, expires_in: float = 900.0, reenroll_node: Optional[str] = None,
                                url: Optional[str] = None) -> Dict:
        return await self._call("POST", "/v1/nodes/enrollments", json={"label": label, "expires_in": expires_in,
                                                                       "reenroll_node": reenroll_node, "url": url})

    async def nodes(self) -> List[Dict]:
        return await self._call("GET", "/v1/nodes")

    async def node(self, node_id: str) -> Dict:
        return await self._call("GET", f"/v1/nodes/{node_id}")

    async def change_node(self, node_id: str, status: str) -> Dict:
        return await self._call("PATCH", f"/v1/nodes/{node_id}", json={"status": status})

    async def resources(self, kind: Optional[str] = None) -> List[Dict]:
        return await self._call("GET", "/v1/resources", params={"kind": kind} if kind else None)

    async def new_generation(self) -> str:
        return (await self._call("POST", "/v1/generation"))["generation"]

    async def export(self) -> Dict:
        return await self._call("GET", "/v1/export")

    async def log(self, since_revision: int = 0) -> List[Dict]:
        return await self._call("GET", "/v1/log", params={"since_revision": since_revision})
