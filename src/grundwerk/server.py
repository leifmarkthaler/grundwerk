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
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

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


class WhoamiRequest(Strict):
    credential: str = Field(min_length=1, max_length=512)


class PrincipalCreate(Strict):
    kind: str
    label: str = Field(min_length=1, max_length=200)
    namespace: Optional[str] = None


class PrincipalChange(Strict):
    label: Optional[str] = Field(default=None, min_length=1, max_length=200)
    status: Optional[str] = None


class CredentialIssue(Strict):
    principal: str
    scope: Optional[ScopeIn] = None
    expires_in: Optional[float] = None


class GroupCreate(Strict):
    name: str = Field(min_length=1, max_length=100)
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


# ---------------------------------------------------------------- the app

def create_app(authority: Authority) -> FastAPI:
    app = FastAPI(title="Grundwerk", version="1", docs_url=None, redoc_url=None, openapi_url=None)

    def caller(authorization: Optional[str] = Header(default=None)) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "a credential is required: Authorization: Bearer <token>")
        return authorization[len("Bearer "):].strip()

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

    @app.exception_handler(ValueError)
    async def _invalid(request: Request, e: ValueError):
        code = 409 if ("exists" in str(e) or "registered" in str(e)) else 400
        return JSONResponse(status_code=code, content={"error": str(e)})

    @app.get("/v1/health")
    def health():
        return {"status": "ok"}

    @app.get("/v1/authority")
    def authority_info(token: str = Depends(caller)):
        return authority.authority_info(token)

    @app.post("/v1/decisions")
    def decisions(body: DecisionRequest, token: str = Depends(caller)):
        d = authority.decide_for(token, body.credential, body.scope.scope(), body.roles)
        if d.outcome == "unavailable":
            raise HTTPException(503, d.reason)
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

    return app
