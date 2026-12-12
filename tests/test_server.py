"""The HTTP API (A4 part 2): every endpoint one Authority method; status codes; decisions for
services without an oracle; filtered listing for user management."""
import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from grundwerk import INSTALLATION, Scope  # noqa: E402
from grundwerk.server import create_app  # noqa: E402

NS_A = {"namespace": "ns-a"}


@pytest.fixture
def api(auth):
    client = TestClient(create_app(auth))

    def call(method, path, token=None, **kw):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return client.request(method, path, headers=headers, **kw)
    call.auth = auth
    return call


def new_principal(api, token, label, namespace=None, roles=()):
    pid = api("POST", "/v1/principals", token, json={"kind": "human", "label": label, "namespace": namespace}).json()["id"]
    for role, scope in roles:
        assert api("POST", "/v1/grants", token, json={"subject": pid, "role": role, "scope": scope}).status_code == 201
    r = api("POST", "/v1/credentials", token, json={"principal": pid})
    assert r.status_code == 201 and r.json()["note"] == "shown once"
    return pid, r.json()["token"]


def test_health_says_nothing_else(api):
    r = api("GET", "/v1/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_authentication_and_authority_info(api):
    assert api("GET", "/v1/authority").status_code == 401
    assert api("GET", "/v1/authority", "gw.crd_0000000000000000.x").status_code == 401
    info = api("GET", "/v1/authority", api.auth.admin).json()
    assert info["authority_id"] == api.auth.authority_id and set(info["policies"]) == {"grundwerk", "test"}


def test_user_management_through_the_api(api):
    admin = api.auth.admin
    alice, alice_token = new_principal(api, admin, "alice", "ns-a", [("test.runner", NS_A)])
    group = api("POST", "/v1/groups", admin, json={"name": "readers", "namespace": "ns-a"}).json()["id"]
    assert api("POST", f"/v1/groups/{group}/members", admin, json={"principal": alice}).status_code == 204
    detail = api("GET", f"/v1/principals/{alice}", admin).json()
    assert detail["groups"] == [group] and [g["role"] for g in detail["grants"]] == ["test.runner"]
    assert all("verifier" not in c for c in detail["credentials"])
    assert api("PATCH", f"/v1/principals/{alice}", admin, json={"label": "Alice"}).json()["label"] == "Alice"
    assert api("POST", "/v1/groups", admin, json={"name": "readers", "namespace": "ns-a"}).status_code == 409
    assert api("POST", "/v1/grants", admin, json={"subject": alice, "role": "test.runner",
                                                   "scope": {"namespace": "NS"}}).status_code == 400
    assert api("POST", "/v1/principals", admin, json={"kind": "human", "label": "x", "extra": 1}).status_code == 422


def test_listing_is_filtered_to_what_the_caller_administers(api):
    admin = api.auth.admin
    nsa, nsa_token = new_principal(api, admin, "ns admin", None, [("test.ns-admin", NS_A)])
    in_a, _ = new_principal(api, admin, "in a", "ns-a")
    in_b, _ = new_principal(api, admin, "in b", "ns-b")
    seen = {p["id"] for p in api("GET", "/v1/principals", nsa_token).json()}
    assert in_a in seen and nsa in seen and in_b not in seen and api.auth.admin_id not in seen
    assert api("GET", f"/v1/principals/{in_b}", nsa_token).status_code == 403
    assert api("GET", "/v1/export", nsa_token).status_code == 403
    assert api("GET", "/v1/log", nsa_token).status_code == 403


def test_cross_domain_protection_holds_over_http(api):
    admin = api.auth.admin
    app_id, app = new_principal(api, admin, "app admin", None, [("test.admin", {})])
    r = api("PATCH", f"/v1/principals/{api.auth.admin_id}", app, json={"status": "disabled"})
    assert r.status_code == 403 and r.json()["decision"]["principal"]["id"] == app_id
    assert api("POST", "/v1/grants", app, json={"subject": app_id, "role": "grundwerk.admin"}).status_code == 403


def test_decisions_for_a_service_and_no_oracle_for_others(api):
    admin = api.auth.admin
    svc, svc_token = new_principal(api, admin, "gleitzeit", None, [("grundwerk.decide.test", {})])
    alice, alice_token = new_principal(api, admin, "alice", "ns-a", [("test.runner", NS_A)])
    r = api("POST", "/v1/decisions", svc_token, json={"credential": alice_token, "scope": NS_A, "roles": ["test.runner"]})
    d = r.json()
    assert r.status_code == 200 and d["outcome"] == "allowed" and d["principal"]["id"] == alice
    assert d["requester"]["principal"]["id"] == svc
    r = api("POST", "/v1/decisions", svc_token, json={"credential": "nonsense", "scope": NS_A, "roles": ["test.runner"]})
    assert r.status_code == 200 and r.json()["outcome"] == "unauthenticated"       # an answer, not an error
    assert api("POST", "/v1/whoami", svc_token, json={"credential": alice_token}).json()["principal"]["id"] == alice
    bodies = []
    for subject in (alice_token, "nonsense", admin):                     # a caller without the decider role
        r = api("POST", "/v1/decisions", alice_token, json={"credential": subject, "scope": NS_A,
                                                             "roles": ["test.runner"]})
        assert r.status_code == 403
        body = r.json()
        bodies.append((body["error"], body["decision"]["principal"]["id"], body["decision"]["outcome"]))
    assert len(set(bodies)) == 1
    assert api("POST", "/v1/whoami", alice_token, json={"credential": admin}).status_code == 403


def test_registering_a_domain_over_http(api):
    admin = api.auth.admin
    owner, _ = new_principal(api, admin, "owner")
    policy = {"domain": "second", "administers": {"second.admin": ["second.admin", "second.user"]},
              "bootstrap_role": "second.admin", "version": "second/1"}
    r = api("POST", "/v1/domains", admin, json={"policy": policy, "first_admin": owner})
    assert r.status_code == 201
    owner_token = r.json()["token"]
    assert api("GET", "/v1/authority", owner_token).json()["policies"]["second"]["version"] == "second/1"
    assert api("POST", "/v1/domains", admin, json={"policy": policy, "first_admin": owner}).status_code == 409


def test_a_held_store_answers_503(api, monkeypatch):
    from grundwerk.store import RecoveryPending

    def held(txn):
        raise RecoveryPending("restored from a backup")
    monkeypatch.setattr(type(api.auth), "_held", staticmethod(held))
    assert api("GET", "/v1/principals", api.auth.admin).status_code == 503
