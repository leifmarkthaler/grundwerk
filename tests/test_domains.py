"""Two policies, one engine (decision 0011): domains, cross-domain protection, domain registration,
last-administrator protection, decisions on behalf of an application."""
import json
import os

import pytest

from grundwerk import INSTALLATION, Authority, NotAuthorized, Policy, Scope
from grundwerk.recovery import local_admin

from conftest import POLICY

NS_A = Scope(namespace="ns-a")
SECOND = Policy(domain="second", administers={"second.admin": {"second.admin", "second.user"}},
                bootstrap_role="second.admin", version="second/1")


def principal(auth, label, *roles, by=None, namespace=None):
    pid = auth.create_principal(by or auth.admin, "human", label, namespace)
    for role, scope in roles:
        auth.grant(by or auth.admin, pid, role, scope)
    _, token = auth.issue_credential(by or auth.admin, pid)
    return pid, token


@pytest.fixture
def app_admin(auth):
    """A test-domain administrator with no infrastructure role."""
    return principal(auth, "app admin", ("test.admin", INSTALLATION))


# ---------------------------------------------------------------- policies and domains

def test_roles_must_carry_their_domain():
    with pytest.raises(ValueError, match="outside the domain"):
        Policy(domain="app", administers={"admin": {"admin"}}, bootstrap_role="admin", version="v")
    with pytest.raises(ValueError, match="outside the domain"):
        Policy(domain="app", administers={"app.admin": {"grundwerk.admin"}}, bootstrap_role="app.admin", version="v")
    infra_named = Policy(domain="grundwerk", administers={"grundwerk.x": {"grundwerk.x"}},
                         bootstrap_role="grundwerk.x", version="v")
    store_like = type("S", (), {"authority_id": "auth_0000000000000000"})()
    with pytest.raises(ValueError, match="Grundwerk's own"):
        Authority(store_like, infra_named)                               # refused before the store is read


def test_bootstrap_gives_infrastructure_and_application_administration_as_two_grants(auth):
    exported = auth.export(auth.admin)
    roles = sorted(g["role"] for g in exported["grants"] if g["subject"] == auth.admin_id)
    assert roles == ["grundwerk.admin", "test.admin"]
    assert set(exported["policies"]) == {"grundwerk", "test"}


def test_an_infrastructure_only_authority(make_store):
    a = Authority(make_store())
    _, admin = a.bootstrap("root")
    assert a.check(admin, INSTALLATION, {"grundwerk.admin"}).allowed
    d = a.check(admin, INSTALLATION, {"test.admin"})
    assert not d.allowed and "no policy registered" in d.reason


# ---------------------------------------------------------------- cross-domain protection

def test_no_privilege_escalation_across_domains(auth, app_admin):
    app_id, app = app_admin
    bob, _ = principal(auth, "bob")
    with pytest.raises(NotAuthorized):
        auth.grant(app, bob, "grundwerk.admin", INSTALLATION)            # an application admin: never infrastructure
    with pytest.raises(NotAuthorized):
        auth.grant(app, bob, "grundwerk.decide.test", INSTALLATION)
    auth.grant(app, bob, "test.runner", NS_A)                            # its own domain: fine
    infra_id, infra = principal(auth, "infra", ("grundwerk.admin", INSTALLATION))
    with pytest.raises(NotAuthorized):
        auth.grant(infra, bob, "test.runner", NS_A)                      # and the reverse
    with pytest.raises(NotAuthorized):
        auth.export(app)                                                 # infrastructure-wide reads too


def test_no_indirect_removal_of_another_domains_authority(auth, app_admin):
    app_id, app = app_admin
    infra_group = auth.create_group(auth.admin, "infra")
    auth.grant(auth.admin, infra_group, "grundwerk.admin", INSTALLATION)
    ops_id, ops = principal(auth, "ops")
    auth.add_member(auth.admin, infra_group, ops_id)
    with pytest.raises(NotAuthorized, match="take away grundwerk.admin"):
        auth.remove_member(app, infra_group, ops_id)                     # through the group
    with pytest.raises(NotAuthorized, match="cannot grant"):
        auth.set_status(app, ops_id, "disabled")                         # group-derived grants count
    with pytest.raises(NotAuthorized, match="cannot grant"):
        auth.set_status(app, auth.admin_id, "disabled")
    with pytest.raises(NotAuthorized, match="cannot grant"):
        auth.rename_principal(app, auth.admin_id, "renamed")
    admin_cred = auth.admin.split(".")[1]
    with pytest.raises(NotAuthorized, match="cannot grant"):
        auth.revoke_credential(app, admin_cred)
    plain, _ = principal(auth, "plain", ("test.runner", NS_A))
    auth.set_status(app, plain, "disabled")                              # its own domain's principals: fine


def test_a_credential_from_an_application_admin_never_carries_infrastructure_roles(auth, app_admin):
    app_id, app = app_admin
    bob = auth.create_principal(app, "human", "bob")
    _, bob_token = auth.issue_credential(app, bob)
    auth.grant(auth.admin, bob, "grundwerk.admin", INSTALLATION)          # later, by the infrastructure admin
    assert not auth.check(bob_token, INSTALLATION, {"grundwerk.admin"}).allowed


# ---------------------------------------------------------------- registering another domain

def test_registering_a_second_domain_establishes_its_first_administrator(auth):
    owner = auth.create_principal(auth.admin, "human", "second owner")
    svc = auth.create_principal(auth.admin, "service", "second service")
    _, owner_token = auth.register_domain(auth.admin, SECOND, owner, decider=svc)
    assert auth.check(owner_token, INSTALLATION, {"second.admin"}).allowed
    assert not auth.check(owner_token, INSTALLATION, {"grundwerk.admin"}).allowed    # only that domain
    assert not auth.check(auth.admin, INSTALLATION, {"second.admin"}).allowed        # existing credentials: no new roles
    bob = auth.create_principal(owner_token, "human", "bob")
    auth.grant(owner_token, bob, "second.user", NS_A)                    # the new admin administers its domain
    with pytest.raises(ValueError, match="registered"):
        auth.register_domain(auth.admin, SECOND, owner)
    reopened = Authority(auth.store, POLICY, SECOND)                       # both bound by digest
    changed = Policy(domain="second", administers={"second.admin": {"second.admin", "second.user", "second.more"}},
                     bootstrap_role="second.admin", version="second/2")
    with pytest.raises(ValueError, match="migration"):
        Authority(auth.store, changed)
    assert reopened.export(auth.admin)["policies"]["second"]["version"] == "second/1"


def test_only_infrastructure_administrators_register_domains(auth, app_admin):
    app_id, app = app_admin
    with pytest.raises(NotAuthorized, match="grundwerk.admin"):
        auth.register_domain(app, SECOND, app_id)


# ---------------------------------------------------------------- the last infrastructure administrator

def test_the_last_infrastructure_administrator_cannot_be_removed_by_accident(auth, tmp_path):
    admin_cred = auth.admin.split(".")[1]
    with pytest.raises(NotAuthorized, match="no usable infrastructure administrator"):
        auth.set_status(auth.admin, auth.admin_id, "disabled")
    with pytest.raises(NotAuthorized, match="no usable infrastructure administrator"):
        auth.revoke_credential(auth.admin, admin_cred)
    grant = next(g["id"] for g in auth.export(auth.admin)["grants"] if g["role"] == "grundwerk.admin")
    with pytest.raises(NotAuthorized, match="no usable infrastructure administrator"):
        auth.revoke_grant(auth.admin, grant)
    second, second_token = principal(auth, "second infra", ("grundwerk.admin", INSTALLATION))
    auth.revoke_credential(auth.admin, admin_cred)                       # another one remains: allowed
    # explicit self-revocation of the last one, then documented local recovery
    last_cred = second_token.split(".")[1]
    auth.revoke_credential(second_token, last_cred, even_if_last=True)
    assert not auth.check(second_token, INSTALLATION, {"grundwerk.admin"}).allowed
    handover = str(tmp_path / "h.json")
    local_admin(auth.store, second, handover)
    token = json.load(open(handover))["credentials"][0]["token"]
    assert oct(os.stat(handover).st_mode & 0o777) == "0o600"
    assert auth.check(token, INSTALLATION, {"grundwerk.admin"}).allowed
    assert auth.log(token)[-1]["op"] == "store.local_admin"


# ---------------------------------------------------------------- decisions on behalf of an application

@pytest.fixture
def decider(auth):
    return principal(auth, "gleitzeit service", ("grundwerk.decide.test", INSTALLATION))


def test_decide_for_names_requester_and_subject(auth, decider):
    svc_id, svc = decider
    alice, alice_token = principal(auth, "alice", ("test.runner", NS_A))
    d = auth.decide_for(svc, alice_token, NS_A, {"test.runner"})
    assert d.allowed and d.principal["id"] == alice and d.requester["principal"]["id"] == svc_id
    assert d.domain == "test" and d.policy_version == "test-roles/1" and d.requester["matched_grants"]
    assert auth.decide_for(svc, "gw.crd_0000000000000000.x", NS_A, {"test.runner"}).outcome == "unauthenticated"


def test_an_unauthorized_requester_learns_nothing_about_the_subject(auth):
    nosy_id, nosy = principal(auth, "nosy service")                      # no decider grant
    alice, alice_token = principal(auth, "alice", ("test.runner", NS_A))
    errors = []
    for subject in (alice_token, "gw.crd_0000000000000000.x", auth.admin):
        with pytest.raises(NotAuthorized) as e:
            auth.decide_for(nosy, subject, NS_A, {"test.runner"})
        d = e.value.decision
        errors.append((d.outcome, d.reason, d.principal["id"], tuple(d.matched_grants), tuple(d.matched_roles)))
        assert d.principal["id"] == nosy_id                               # only about the requester
    assert len(set(errors)) == 1                                          # identical whatever the subject


def test_a_decider_decides_for_its_domain_only(auth, decider):
    svc_id, svc = decider
    owner = auth.create_principal(auth.admin, "human", "o")
    auth.register_domain(auth.admin, SECOND, owner)
    alice, alice_token = principal(auth, "alice")
    with pytest.raises(NotAuthorized, match="second"):
        auth.decide_for(svc, alice_token, NS_A, {"second.user"})
    with pytest.raises(ValueError, match="one domain"):
        auth.decide_for(svc, alice_token, NS_A, {"test.runner", "second.user"})
