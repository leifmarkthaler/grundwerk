"""The Grundwerk API (v1) - the authority over HTTP, for Gleitzeit and administrators
(docs/design/server-draft.md 2 and 8; decisions 0006, 0009, 0011). Requires `grundwerk[server]`.

Every endpoint calls exactly one Authority method - the same checks as the library and the command
line, nothing added, nothing bypassed. The caller authenticates with its own credential in the
`Authorization: Bearer` header; a credential being judged travels only in a request body. Neither
appears in a URL or a log.

    GET    /v1/health                         {"status": "ok"} - nothing else, no authentication
    GET    /v1/authority                      identity, schema, registered policies
    POST   /v1/decisions                      decide_for - the requester needs grundwerk.decide.<domain>
    POST   /v1/whoami                         whoami_for - for decider services
    GET    /v1/principals[/{id}]              filtered to what the caller administers (and itself)
    POST   /v1/principals                     create
    PATCH  /v1/principals/{id}                label and/or status
    POST   /v1/credentials                    issue - the token is in the answer, once
    DELETE /v1/credentials/{id}[?even_if_last=true]
    GET    /v1/groups                         filtered
    POST   /v1/groups
    POST   /v1/groups/{id}/members            {"principal": ...}
    DELETE /v1/groups/{id}/members/{principal}
    GET    /v1/grants[?subject=...]           filtered
    POST   /v1/grants
    DELETE /v1/grants/{id}
    POST   /v1/domains                        register_domain - the first administrator's token in the answer
    POST   /v1/generation                     new_generation
    GET    /v1/export, /v1/log                infrastructure administrators

Status codes: 401 the caller is not authenticated, 403 refused (with the decision about the caller,
never about a judged credential), 400 invalid input, 409 a conflict (a name or domain exists), 503 the
store is unavailable, migrating or awaiting recovery. A decision is an answer: 200 with its outcome in
the body - only the caller's own failure is an HTTP error."""
import json
from typing import Any, Dict, List, Optional, Tuple

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from . import hashing, names
from .authority import Authority, NotAuthorized, Policy
from .scope import Scope, ScopeError
from .store import Conflict, Unavailable


# ---------------------------------------------------------------- models

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScopeIn(Strict):
    namespace: Optional[str] = None
    node: Optional[str] = None
    kind: Optional[str] = None
    id: Optional[str] = None

    def scope(self) -> Scope:
        return Scope(namespace=self.namespace, node=self.node, kind=self.kind, id=self.id)


class DecisionRequest(Strict):
    credential: str = Field(min_length=1, max_length=512)
    scope: ScopeIn = ScopeIn()
    roles: List[str] = Field(min_length=1, max_length=32)
    context: Optional[Dict[str, Any]] = None       # v4 rules - checked by the authority (hashing.check_context)
    nonce: Optional[str] = None


# /v1/decisions reads its body itself (H): the size is bounded while reading (_BodyLimit), the
# nesting by a single linear scan before any JSON parser runs, then strict_loads, then the model -
# all of it in a worker thread, off the event loop. The context's own depth limit is 4 (in a request:
# 5 with the request object); 8 leaves room.
MAX_REQUEST_NESTING = 8


def _scan_nesting(raw: bytes, limit: int) -> Tuple[bool, int]:
    """(bracket depth of `raw` stays within `limit`, bytes examined). One pass over the bytes, each
    looked at once, constant extra space; any byte sequence - malformed JSON, unterminated strings,
    runs of backslashes or quotes, bytes that are not UTF-8 - takes time linear in its length. Strings
    are skipped (a backslash escapes the next byte); brackets outside strings are counted. It judges
    only the depth: validity is the strict parser's job."""
    depth, in_string, escaped, examined = 0, False, False, 0
    for b in raw:
        examined += 1
        if in_string:
            if escaped:
                escaped = False
            elif b == 0x5C:                  # backslash
                escaped = True
            elif b == 0x22:                  # quote
                in_string = False
        elif b == 0x22:
            in_string = True
        elif b == 0x5B or b == 0x7B:         # [ {
            depth += 1
            if depth > limit:
                return False, examined
        elif b == 0x5D or b == 0x7D:         # ] }
            depth -= 1
    return True, examined


def _nesting_within(raw: bytes, limit: int) -> bool:
    return _scan_nesting(raw, limit)[0]


_KNOWN_FIELDS = frozenset({"credential", "scope", "roles", "context", "nonce"})


def _decision_request(raw: bytes):
    """The body of /v1/decisions: a DecisionRequest, or (status, error) - errors name the rule, never
    a value or a field name the caller chose (E, F3)."""
    if not _nesting_within(raw, MAX_REQUEST_NESTING):
        return 400, f"request nested deeper than {MAX_REQUEST_NESTING}"
    try:
        data = hashing.strict_loads(raw)
    except (ValueError, RecursionError):
        return 400, ("request is not strict JSON (syntax, duplicate keys, NaN, Infinity, a number beyond a "
                     "double, or invalid UTF-8)")
    try:
        return DecisionRequest.model_validate(data)
    except ValidationError as e:
        known = sorted({str(x["loc"][0]) for x in e.errors() if x.get("loc") and x["loc"][0] in _KNOWN_FIELDS})
        unknown = any(x.get("loc") and x["loc"][0] not in _KNOWN_FIELDS for x in e.errors())
        what = ([f"field {', '.join(known)}"] if known else []) + (["unknown field(s)"] if unknown else [])
        return 422, (f"invalid request: {e.error_count()} problem(s) - " + ("; ".join(what) or "the body") +
                     " (fields: credential, scope, roles, context, nonce)")


class WhoamiRequest(Strict):
    credential: str = Field(min_length=1, max_length=512)


# name and label fields: a raw bound for request safety; the limit itself is the core's, after NFC
class PrincipalCreate(Strict):
    kind: str
    label: str = Field(min_length=1, max_length=names.LABEL_MAX * names.RAW_FACTOR)
    namespace: Optional[str] = None


class PrincipalChange(Strict):
    label: Optional[str] = Field(default=None, min_length=1, max_length=names.LABEL_MAX * names.RAW_FACTOR)
    status: Optional[str] = None


class CredentialIssue(Strict):
    principal: str
    scope: Optional[ScopeIn] = None
    expires_in: Optional[float] = None


class GroupCreate(Strict):
    name: str = Field(min_length=1, max_length=names.GROUP_NAME_MAX * names.RAW_FACTOR)
    namespace: Optional[str] = None


class Member(Strict):
    principal: str


class GrantCreate(Strict):
    subject: str
    role: str
    scope: ScopeIn = ScopeIn()


class DomainRegister(Strict):
    policy: Dict[str, Any]
    first_admin: str
    decider: Optional[str] = None


class EnrollmentCreate(Strict):
    label: str = Field(min_length=1, max_length=128)
    expires_in: float = 900.0
    reenroll_node: Optional[str] = None
    url: Optional[str] = None             # the controller's https URL - with it, the answer carries a bundle


class NodeChange(Strict):
    status: str


class Enroll(Strict):
    code: str = Field(min_length=1, max_length=256)
    label: str = Field(min_length=1, max_length=names.NODE_LABEL_MAX * names.RAW_FACTOR)
    descriptors: Optional[List[Dict[str, Any]]] = None


class SessionStart(Strict):
    interval_s: float = 15.0


class Heartbeat(Strict):
    session: str = Field(min_length=1, max_length=64)
    seq: int
    values: Dict[str, Any]


class Resources(Strict):
    descriptors: List[Dict[str, Any]]


# ---------------------------------------------------------------- the app

def _caller(authorization: Optional[str] = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "a credential is required: Authorization: Bearer <token>")
    return authorization[len("Bearer "):].strip()


def _common_handlers(app: FastAPI) -> None:
    from .nodes import InvalidCode, NotFound
    from .observations import HeartbeatRejected, RateLimited

    @app.exception_handler(NotAuthorized)
    async def _refused(request: Request, e: NotAuthorized):
        d = e.decision
        return JSONResponse(status_code=401 if d.outcome == "unauthenticated" else 403,
                            content={"error": str(e), "decision": d.to_dict()})

    @app.exception_handler(Unavailable)
    async def _unavailable(request: Request, e: Unavailable):
        return JSONResponse(status_code=503, content={"error": f"{type(e).__name__}: {e}"})

    @app.exception_handler(Conflict)
    async def _conflict(request: Request, e: Conflict):
        return JSONResponse(status_code=503, content={"error": str(e)})

    @app.exception_handler(ScopeError)
    async def _bad_scope(request: Request, e: ScopeError):
        return JSONResponse(status_code=400, content={"error": str(e)})

    @app.exception_handler(InvalidCode)
    async def _code(request: Request, e: InvalidCode):
        return JSONResponse(status_code=401, content={"error": "invalid enrollment code"})

    @app.exception_handler(NotFound)
    async def _absent(request: Request, e: NotFound):
        return JSONResponse(status_code=404, content={"error": "not found"})

    @app.exception_handler(HeartbeatRejected)
    async def _beat(request: Request, e: HeartbeatRejected):
        return JSONResponse(status_code=429 if isinstance(e, RateLimited) else 409,
                            content={"error": str(e), "kind": type(e).__name__})

    @app.exception_handler(ValueError)
    async def _invalid(request: Request, e: ValueError):
        code = 409 if ("exists" in str(e) or "registered" in str(e)) else 400
        return JSONResponse(status_code=code, content={"error": str(e)})


class _BodyLimit:
    """Refuse a request body above `max_bytes` (413) - by its declared length before anything is read,
    and while reading: the body is read here chunk by chunk and abandoned as soon as it passes the
    limit, so a body sent without a length (chunked) is never buffered beyond `max_bytes` plus one
    chunk. A body within the limit is handed on unchanged."""

    def __init__(self, app, max_bytes: int):
        self.app, self.max = app, max_bytes

    async def _refuse(self, send):
        body = json.dumps({"error": f"request body above {self.max} bytes"}).encode()
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max):
            return await self._refuse(send)
        chunks, seen = [], 0
        while True:
            message = await receive()
            if message["type"] != "http.request":          # the client went away
                return
            chunk = message.get("body", b"")
            seen += len(chunk)
            if seen > self.max:
                return await self._refuse(send)
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


def _limit_body(app: FastAPI, max_bytes: int) -> None:
    app.add_middleware(_BodyLimit, max_bytes=max_bytes)


class _Window:
    """At most `n` events per `seconds` - a small in-process limit (enrollment attempts)."""

    def __init__(self, n: int, seconds: float):
        import collections
        import threading
        import time
        self.n, self.seconds, self.events = n, seconds, collections.deque()
        self.lock, self.time = threading.Lock(), time.monotonic

    def allow(self) -> bool:
        with self.lock:
            now = self.time()
            while self.events and now - self.events[0] > self.seconds:
                self.events.popleft()
            if len(self.events) >= self.n:
                return False
            self.events.append(now)
            return True


def create_node_app(authority: Authority, max_body: int = 64 * 1024, enroll_per_minute: int = 30) -> FastAPI:
    """The remote TLS listener's app - restricted (decision 0012 amendment 7): health, enrollment and
    a node's own endpoints only. No administration, no discovery, no decisions, no user management."""
    from .nodes import Registry
    from .observations import Observations
    reg = Registry(authority)
    obs = Observations(reg)
    app = FastAPI(title="Grundwerk nodes", version="1", docs_url=None, redoc_url=None, openapi_url=None)
    _common_handlers(app)
    _limit_body(app, max_body)
    attempts = _Window(enroll_per_minute, 60.0)

    @app.get("/v1/health")
    def health():
        return {"status": "ok"}

    @app.post("/v1/nodes/enroll", status_code=201)
    def enroll(body: Enroll):
        if not attempts.allow():
            raise HTTPException(429, "too many enrollment attempts - wait a minute")
        node_id, token = reg.enroll(body.code, body.label, body.descriptors)
        return {"node": node_id, "authority_id": authority.authority_id, "token": token, "note": "shown once"}

    @app.post("/v1/nodes/self/session", status_code=201)
    def session(body: SessionStart, token: str = Depends(_caller)):
        return obs.start_session(token, body.interval_s)

    @app.post("/v1/nodes/self/heartbeat")
    def heartbeat(body: Heartbeat, token: str = Depends(_caller)):
        return obs.heartbeat(token, body.session, body.seq, body.values)

    @app.put("/v1/nodes/self/resources")
    def resources(body: Resources, token: str = Depends(_caller)):
        return reg.put_resources(token, body.descriptors)

    @app.post("/v1/nodes/self/rotate", status_code=201)
    def rotate(token: str = Depends(_caller)):
        cid, new = reg.rotate(token)
        return {"credential": cid, "token": new, "note": "confirm with the new token"}

    @app.post("/v1/nodes/self/rotate/confirm")
    def confirm(token: str = Depends(_caller)):
        return reg.confirm_rotation(token)

    return app


def create_app(authority: Authority, ca_path: Optional[str] = None, max_body: int = 1024 * 1024) -> FastAPI:
    """The local API (the unix socket): everything, each endpoint one Authority/Registry method."""
    from .nodes import Registry
    from .observations import Observations
    reg = Registry(authority)
    obs = Observations(reg)
    app = FastAPI(title="Grundwerk", version="1", docs_url=None, redoc_url=None, openapi_url=None)
    _common_handlers(app)
    _limit_body(app, max_body)
    caller = _caller

    @app.get("/v1/health")
    def health():
        return {"status": "ok"}

    @app.get("/v1/authority")
    def authority_info(token: str = Depends(caller)):
        return authority.authority_info(token)

    @app.post("/v1/decisions")
    async def decisions(request: Request, token: str = Depends(caller)):
        """Errors name the rule, never a value of the request (E)."""
        raw = await request.body()
        body = await run_in_threadpool(_decision_request, raw)          # off the event loop
        if isinstance(body, tuple):
            return JSONResponse(status_code=body[0], content={"error": body[1]})
        d = await run_in_threadpool(authority.decide_for, token, body.credential, body.scope.scope(), body.roles,
                                    body.context, body.nonce)
        if d.outcome == "unavailable":
            return JSONResponse(status_code=503, content={"error": d.reason, "decision": d.to_dict()})
        return d.to_dict()

    @app.post("/v1/whoami")
    def whoami(body: WhoamiRequest, token: str = Depends(caller)):
        return {"principal": authority.whoami_for(token, body.credential)}

    @app.get("/v1/principals")
    def principals(token: str = Depends(caller)):
        return authority.list_principals(token)

    @app.get("/v1/principals/{principal_id}")
    def principal(principal_id: str, token: str = Depends(caller)):
        return authority.get_principal(token, principal_id)

    @app.post("/v1/principals", status_code=201)
    def create_principal(body: PrincipalCreate, token: str = Depends(caller)):
        return {"id": authority.create_principal(token, body.kind, body.label, body.namespace)}

    @app.patch("/v1/principals/{principal_id}")
    def change_principal(principal_id: str, body: PrincipalChange, token: str = Depends(caller)):
        if body.label is None and body.status is None:
            raise HTTPException(400, "nothing to change: label and/or status")
        if body.label is not None:
            authority.rename_principal(token, principal_id, body.label)
        if body.status is not None:
            authority.set_status(token, principal_id, body.status)
        return authority.get_principal(token, principal_id)

    @app.post("/v1/credentials", status_code=201)
    def issue(body: CredentialIssue, token: str = Depends(caller)):
        cid, secret = authority.issue_credential(token, body.principal, body.scope.scope() if body.scope else None,
                                                 body.expires_in)
        return {"id": cid, "token": secret, "note": "shown once"}

    @app.delete("/v1/credentials/{credential_id}", status_code=204)
    def revoke(credential_id: str, even_if_last: bool = False, token: str = Depends(caller)):
        authority.revoke_credential(token, credential_id, even_if_last=even_if_last)

    @app.get("/v1/groups")
    def groups(token: str = Depends(caller)):
        return authority.list_groups(token)

    @app.post("/v1/groups", status_code=201)
    def create_group(body: GroupCreate, token: str = Depends(caller)):
        return {"id": authority.create_group(token, body.name, body.namespace)}

    @app.post("/v1/groups/{group_id}/members", status_code=204)
    def add_member(group_id: str, body: Member, token: str = Depends(caller)):
        authority.add_member(token, group_id, body.principal)

    @app.delete("/v1/groups/{group_id}/members/{principal_id}", status_code=204)
    def remove_member(group_id: str, principal_id: str, token: str = Depends(caller)):
        authority.remove_member(token, group_id, principal_id)

    @app.get("/v1/grants")
    def grants(subject: Optional[str] = None, token: str = Depends(caller)):
        return authority.list_grants(token, subject)

    @app.post("/v1/grants", status_code=201)
    def create_grant(body: GrantCreate, token: str = Depends(caller)):
        return {"id": authority.grant(token, body.subject, body.role, body.scope.scope())}

    @app.delete("/v1/grants/{grant_id}", status_code=204)
    def revoke_grant(grant_id: str, token: str = Depends(caller)):
        authority.revoke_grant(token, grant_id)

    @app.post("/v1/domains", status_code=201)
    def register_domain(body: DomainRegister, token: str = Depends(caller)):
        cid, secret = authority.register_domain(token, Policy.from_dict(body.policy), body.first_admin, body.decider)
        return {"credential": cid, "token": secret, "note": "the first administrator's token - shown once"}

    @app.post("/v1/generation")
    def generation(token: str = Depends(caller)):
        return {"generation": authority.new_generation(token)}

    @app.get("/v1/export")
    def export(token: str = Depends(caller)):
        return authority.export(token)

    @app.get("/v1/log")
    def log(since_revision: int = 0, token: str = Depends(caller)):
        return authority.log(token, since_revision)

    # nodes: administration and discovery (node agents use the TLS listener's app)
    @app.post("/v1/nodes/enrollments", status_code=201)
    def create_enrollment(body: EnrollmentCreate, token: str = Depends(caller)):
        code_id, code = reg.create_enrollment(token, body.label, body.expires_in, body.reenroll_node)
        out = {"id": code_id, "code": code, "note": "shown once"}
        if body.url:
            if not ca_path:
                raise HTTPException(400, "no TLS listener configured - no CA to put in a bundle")
            from .tls import enrollment_bundle
            out["bundle"] = enrollment_bundle(body.url, code, ca_path)
        return out

    @app.get("/v1/nodes")
    def nodes(token: str = Depends(caller)):
        return reg.list_nodes(token, observe=obs.liveness)

    @app.get("/v1/nodes/{node_id}")
    def node(node_id: str, token: str = Depends(caller)):
        return reg.get_node(token, node_id, observe=obs.liveness)

    @app.patch("/v1/nodes/{node_id}")
    def change_node(node_id: str, body: NodeChange, token: str = Depends(caller)):
        reg.set_status(token, node_id, body.status)
        return reg.get_node(token, node_id, observe=obs.liveness)

    @app.get("/v1/resources")
    def resources(kind: Optional[str] = None, token: str = Depends(caller)):
        return reg.list_resources(token, kind)

    return app
