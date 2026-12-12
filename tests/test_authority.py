"""The identity core's acceptance tests (grundwerk decisions 0002/0003, design reviews in
docs/design/) - each on SQLite and Redis (conftest)."""
import json
import threading
import time

import pytest

from grundwerk import INSTALLATION, Authority, NotAuthorized, RedisStore, Scope, ids
from grundwerk.store import RedisStore, Unavailable

from conftest import POLICY, drop, redis_client

NS_A, NS_B = Scope(namespace="ns-a"), Scope(namespace="ns-b")


def user(auth, label="alice", namespace=None, kind="human"):
    pid = auth.create_principal(auth.admin, kind, label, namespace)
    _, token = auth.issue_credential(auth.admin, pid)
    return pid, token


# ---------------------------------------------------------------- identity

def test_bootstrap_once_and_ids_are_opaque(auth):
    assert ids.is_id(auth.admin_id, "human")
    with pytest.raises(ValueError, match="already bootstrapped"):
        auth.bootstrap("again")


def test_rename_keeps_the_id_and_changes_the_entity_hash(auth):
    pid, token = user(auth)
    before = auth.entity_hash(auth.admin, pid)
    auth.rename_principal(auth.admin, pid, "Alice B.")
    assert auth.whoami(token)["id"] == pid and auth.whoami(token)["label"] == "Alice B."
    assert auth.entity_hash(auth.admin, pid) != before


def test_kinds_are_explicit(auth):
    for kind in ("human", "service", "worker"):
        pid = auth.create_principal(auth.admin, kind, f"a {kind}")
        assert ids.is_id(pid, kind)
    with pytest.raises(ValueError):
        auth.create_principal(auth.admin, "run", "a run")      # runs are derived, never accounts


def test_ids_survive_a_reconnect(make_store):
    store = make_store()
    a = Authority(store, POLICY)
    admin_id, admin = a.bootstrap("root")
    b = Authority(RedisStore(redis_client(), store.authority_id), POLICY)     # a new connection
    assert b.whoami(admin)["id"] == admin_id
    assert b.check(admin, NS_A, {"test.admin"}).allowed


def test_a_store_with_foreign_meta_is_refused(client, make_store):
    store = make_store()
    client.hset(store.k.meta, "authority_id", '"auth_0000000000000000"')
    with pytest.raises(ValueError, match="belongs to authority"):
        RedisStore(client, store.authority_id)


# ---------------------------------------------------------------- credentials

def test_credentials_unauthenticated_cases(auth):
    pid, token = user(auth)
    auth.grant(auth.admin, pid, "test.runner", NS_A)
    assert auth.check(token, NS_A, {"test.runner"}).allowed
    for bad in ("", "nonsense", token[:-1] + ("A" if token[-1] != "A" else "B"), "gw.crd_0000000000000000.x"):
        d = auth.check(bad, NS_A, {"test.runner"})
        assert d.outcome == "unauthenticated" and d.principal is None
    auth.set_status(auth.admin, pid, "disabled")
    assert auth.check(token, NS_A, {"test.runner"}).reason == "principal not active"


def test_revocation_is_per_credential_and_rotation_keeps_the_principal(auth):
    pid, old = user(auth)
    auth.grant(auth.admin, pid, "test.runner", NS_A)
    new_cid, new = auth.issue_credential(auth.admin, pid)
    old_cid = old.split(".")[1]
    auth.revoke_credential(auth.admin, old_cid)
    assert auth.check(old, NS_A, {"test.runner"}).reason == "credential revoked"
    d = auth.check(new, NS_A, {"test.runner"})
    assert d.allowed and d.principal["id"] == pid


def test_expiry(make_store):
    clock = [1000.0]
    a = Authority(make_store(), POLICY, clock=lambda: clock[0])
    _, admin = a.bootstrap("root")
    pid = a.create_principal(admin, "service", "svc")
    a.grant(admin, pid, "test.runner", NS_A)
    _, token = a.issue_credential(admin, pid, expires_in=60)
    assert a.check(token, NS_A, {"test.runner"}).allowed
    clock[0] += 60
    assert a.check(token, NS_A, {"test.runner"}).reason == "credential expired"


def test_a_credential_limited_to_a_scope_cannot_act_outside_it(auth):
    pid, _ = user(auth)
    auth.grant(auth.admin, pid, "test.runner", INSTALLATION)
    _, narrow = auth.issue_credential(auth.admin, pid, scope=Scope(namespace="ns-a", kind="pool", id="gpu"))
    assert auth.check(narrow, Scope(namespace="ns-a", kind="pool", id="gpu"), {"test.runner"}).allowed
    assert not auth.check(narrow, NS_A, {"test.runner"}).allowed
    assert not auth.check(narrow, NS_B, {"test.runner"}).allowed


# ---------------------------------------------------------------- groups and grants

def test_membership_alone_grants_nothing_and_groups_confer_their_grants(auth):
    pid, token = user(auth)
    g1 = auth.create_group(auth.admin, "readers", "ns-a")
    g2 = auth.create_group(auth.admin, "runners", "ns-a")
    auth.add_member(auth.admin, g1, pid)
    auth.add_member(auth.admin, g2, pid)                      # several memberships
    assert not auth.check(token, NS_A, {"test.viewer", "test.runner"}).allowed
    gid = auth.grant(auth.admin, g2, "test.runner", NS_A)
    d = auth.check(token, NS_A, {"test.runner"})
    assert d.allowed and d.matched_grants == [gid]
    auth.remove_member(auth.admin, g2, pid)
    assert not auth.check(token, NS_A, {"test.runner"}).allowed


def test_group_names_are_local_to_their_namespace(auth):
    a = auth.create_group(auth.admin, "researchers", "ns-a")
    b = auth.create_group(auth.admin, "researchers", "ns-b")
    assert a != b
    with pytest.raises(ValueError, match="exists"):
        auth.create_group(auth.admin, "researchers", "ns-a")


def test_grants_follow_scope_containment_only(auth):
    pid, token = user(auth)
    auth.grant(auth.admin, pid, "test.runner", Scope(namespace="ns-a"))
    assert auth.check(token, Scope(namespace="ns-a", kind="pool", id="gpu"), {"test.runner"}).allowed
    assert not auth.check(token, Scope(namespace="ns-ab"), {"test.runner"}).allowed
    assert not auth.check(token, INSTALLATION, {"test.runner"}).allowed
    assert not auth.check(token, Scope(node="ns-a"), {"test.runner"}).allowed
    assert not auth.check(token, NS_A, {"test.viewer"}).allowed     # another role


# ---------------------------------------------------------------- delegated administration

@pytest.fixture
def ns_admin(auth):
    pid, token = user(auth, "ns admin")
    auth.grant(auth.admin, pid, "test.ns-admin", NS_A)
    return pid, token


def test_a_namespace_admin_stays_within_its_namespace_and_ceiling(auth, ns_admin):
    _, nsa = ns_admin
    bob = auth.create_principal(nsa, "human", "bob", "ns-a")
    auth.grant(nsa, bob, "test.runner", NS_A)                       # within the ceiling
    for role, scope in (("test.runner", NS_B), ("test.admin", NS_A), ("test.ns-admin", NS_A), ("test.runner", INSTALLATION)):
        with pytest.raises(NotAuthorized):
            auth.grant(nsa, bob, role, scope)
    with pytest.raises(NotAuthorized):
        auth.create_principal(nsa, "human", "elsewhere", "ns-b")
    with pytest.raises(NotAuthorized):
        auth.create_principal(nsa, "human", "installation-wide")


def test_no_escalation_through_membership_credentials_or_reenabling(auth, ns_admin):
    nsa_id, nsa = ns_admin
    privileged = auth.create_group(auth.admin, "powerful", "ns-a")
    auth.grant(auth.admin, privileged, "test.admin", NS_A)          # more than ns-admin may grant
    with pytest.raises(NotAuthorized, match="membership would confer"):
        auth.add_member(nsa, privileged, nsa_id)               # adding itself
    local_admin = auth.create_principal(auth.admin, "human", "local admin", "ns-a")
    auth.grant(auth.admin, local_admin, "test.admin", NS_A)
    with pytest.raises(NotAuthorized, match="credential would carry"):
        auth.issue_credential(nsa, local_admin)                 # acting as a stronger principal
    auth.set_status(auth.admin, local_admin, "disabled")
    with pytest.raises(NotAuthorized, match="re-enabling"):
        auth.set_status(nsa, local_admin, "active")
    with pytest.raises(NotAuthorized):
        auth.new_generation(nsa)


def test_a_refused_operation_changes_nothing(auth, ns_admin):
    _, nsa = ns_admin
    before = auth.export(auth.admin), len(auth.log(auth.admin))
    with pytest.raises(NotAuthorized) as e:
        auth.grant(nsa, auth.admin_id, "test.admin", INSTALLATION)
    assert e.value.decision.outcome == "denied"
    assert (auth.export(auth.admin), len(auth.log(auth.admin))) == before


# ---------------------------------------------------------------- decisions as evidence

def test_a_decision_names_the_state_it_used(auth):
    pid, token = user(auth)
    g = auth.grant(auth.admin, pid, "test.runner", NS_A)
    d = auth.check(token, NS_A, {"test.runner", "test.admin"})
    assert d.principal == {"authority_id": auth.authority_id, "id": pid, "kind": "human"}
    assert d.matched_grants == [g] and d.matched_roles == ["test.runner"] and d.policy_version == "test-roles/1"
    assert set(d.store) == {"authority_id", "store_id", "generation", "revision"}
    assert d.store["revision"] == auth.log(auth.admin)[-1]["revision"]
    assert d.decision_hash.startswith("grundwerk:decision:v4:sha256:")         # v4 since 0.1.5
    later = auth.check(token, NS_A, {"test.runner", "test.admin"})
    assert later.decision_hash != d.decision_hash or later.at == d.at


def test_no_secret_in_decisions_log_or_export(auth):
    pid, token = user(auth)
    auth.grant(auth.admin, pid, "test.runner", NS_A)
    secret = token.split(".")[2]
    texts = [json.dumps(auth.check(token, NS_A, {"test.runner"}).to_dict()), json.dumps(auth.log(auth.admin)),
             json.dumps(auth.export(auth.admin))]
    assert not any(secret in t or token in t or auth.admin in t for t in texts)
    assert all("verifier" not in c for c in auth.export(auth.admin)["credentials"])


def test_every_change_is_logged_with_its_revision(auth):
    pid, _ = user(auth)
    auth.grant(auth.admin, pid, "test.runner", NS_A)
    log = auth.log(auth.admin)
    assert [e["op"] for e in log] == ["bootstrap", "principal.create", "credential.issue", "grant.create"]
    assert [e["revision"] for e in log] == [1, 2, 3, 4]
    assert all(e["actor"] in (None, auth.admin_id) for e in log)


# ---------------------------------------------------------------- failure, authorities, generations

def test_an_unavailable_store_never_allows(auth, monkeypatch):
    def broken(*a, **k):
        raise Unavailable("down")
    monkeypatch.setattr(auth.store, "run", broken)
    d = auth.check(auth.admin, INSTALLATION, {"test.admin"})
    assert d.outcome == "unavailable" and not d.allowed


def test_an_unreachable_redis_is_unavailable_not_allowed():  # noqa: D103
    import redis
    with pytest.raises(Unavailable):
        RedisStore(redis.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.5), ids.new_id("authority"),
                   create=True)


def test_two_authorities_never_mix(make_store):
    a, b = Authority(make_store(), POLICY), Authority(make_store(), POLICY)
    _, ta = a.bootstrap("root")
    _, tb = b.bootstrap("root")
    ga, gb = a.create_group(ta, "researchers", "ns-a"), b.create_group(tb, "researchers", "ns-a")
    assert a.authority_id != b.authority_id and ga != gb
    assert b.check(ta, NS_A, {"test.admin"}).outcome == "unauthenticated"   # A's token means nothing to B
    assert a.check(ta, NS_A, {"test.admin"}).principal["authority_id"] == a.authority_id


def restore_copy(src, dst, aid):
    """A restored backup of one authority: its keys as they were, in another database."""
    for k in src.scan_iter("{gw:" + aid + "}*"):
        dst.restore(k, 0, src.dump(k), replace=True)


def test_a_restored_backup_gets_a_new_generation(make_store, client):
    store = make_store()
    aid = store.authority_id
    a = Authority(store, POLICY)
    _, admin = a.bootstrap("root")
    other = redis_client(db=14)
    try:
        restore_copy(client, other, aid)                                 # the backup, restored elsewhere
        before = a.check(admin, NS_A, {"test.admin"}).store
        restored = Authority(RedisStore(other, aid), POLICY)
        assert restored.check(admin, NS_A, {"test.admin"}).store == before    # indistinguishable - hence:
        gen = restored.new_generation(admin)
        after = restored.check(admin, NS_A, {"test.admin"}).store
        assert after["generation"] == gen != before["generation"] and after["authority_id"] == aid
    finally:
        drop(other, aid)


def test_concurrent_changes_give_decisions_consistent_with_one_revision(make_store):
    """Grant and revoke while others check: every decision must equal what the log says held
    at the revision it names (no decision mixes two states)."""
    a = Authority(make_store(), POLICY)
    _, admin = a.bootstrap("root")
    pid = a.create_principal(admin, "human", "alice")
    _, token = a.issue_credential(admin, pid)
    group = a.create_group(admin, "runners", "ns-a")
    a.grant(admin, group, "test.runner", NS_A)
    decisions, errors, stop = [], [], threading.Event()

    def writer():
        try:
            for _ in range(25):
                a.add_member(admin, group, pid)
                time.sleep(0.004)                              # both states must be observable
                a.remove_member(admin, group, pid)
                time.sleep(0.004)
        except Exception as e:  # noqa: BLE001
            errors.append(e)
        finally:
            stop.set()

    def reader():
        while not stop.is_set():
            decisions.append(a.check(token, NS_A, {"test.runner"}))

    threads = [threading.Thread(target=writer)] + [threading.Thread(target=reader) for _ in range(3)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    member_at = {}
    member = False
    for e in a.log(admin):
        if e["op"] == "group.add_member":
            member = True
        elif e["op"] == "group.remove_member":
            member = False
        member_at[e["revision"]] = member
    revisions = sorted(member_at)

    def held(rev):
        last = max(r for r in revisions if r <= rev)
        return member_at[last]
    assert decisions and all(d.allowed == held(d.store["revision"]) for d in decisions)
    assert {d.allowed for d in decisions} == {True, False}


def test_opening_never_creates_an_empty_authority(client):
    """A Redis that comes up without its data must fail, not serve a fresh empty authority."""
    from grundwerk.store import Missing
    aid = ids.new_id("authority")
    with pytest.raises(Missing, match="restore it from a backup"):
        RedisStore(client, aid)
    assert not list(client.scan_iter("{gw:" + aid + "}*"))       # nothing was written
