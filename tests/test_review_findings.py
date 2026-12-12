"""ChatGPT's review of 78c974b (2026-12-12): each finding as a test, written to fail on that code."""
import math
import threading

import pytest

from grundwerk import INSTALLATION, Authority, NotAuthorized, Policy, Scope, ScopeError, ids
from grundwerk.store import RedisStore

from conftest import POLICY, redis_client

NS_A = Scope(namespace="ns-a")


def test_p0_a_delegated_credential_does_not_inherit_later_privileges(auth):
    nsa = auth.create_principal(auth.admin, "human", "ns admin")
    _, nsa_token = auth.issue_credential(auth.admin, nsa)
    auth.grant(auth.admin, nsa, "test.ns-admin", NS_A)
    bob = auth.create_principal(nsa_token, "human", "bob", "ns-a")
    _, bob_token = auth.issue_credential(nsa_token, bob)       # the ns admin holds bob's token
    auth.grant(auth.admin, bob, "test.admin", INSTALLATION)         # later: bob becomes installation admin
    d = auth.check(bob_token, INSTALLATION, {"test.admin"})
    assert not d.allowed, "a credential issued by a namespace admin must stay within that admin's ceiling"
    _, fresh = auth.issue_credential(auth.admin, bob)          # bob's own admin credential works
    assert auth.check(fresh, INSTALLATION, {"test.admin"}).allowed


def test_p1_the_policy_cannot_be_changed_after_construction():
    pol = Policy(domain="test", administers={"test.admin": {"test.admin", "test.runner"}}, bootstrap_role="test.admin", version="v1")
    with pytest.raises((TypeError, AttributeError)):
        pol.administers["test.admin"].add("root")
    with pytest.raises(TypeError):
        pol.administers["test.root"] = {"test.root"}


@pytest.mark.parametrize("bad", [0, -1, math.inf, math.nan])
def test_p1_invalid_expiry_is_refused(auth, bad):
    pid = auth.create_principal(auth.admin, "service", "svc")
    with pytest.raises(ValueError):
        auth.issue_credential(auth.admin, pid, expires_in=bad)


@pytest.mark.parametrize("bad", ["ns-a\n", "ns-a\r\n"])
def test_p2_a_trailing_newline_is_not_a_valid_scope(bad):
    with pytest.raises(ScopeError):
        Scope(namespace=bad)


def test_p2_a_trailing_newline_is_not_a_valid_id():
    assert not ids.is_id(ids.new_id("human") + "\n")


def test_p0_redis_initialization_is_atomic():
    try:
        c = redis_client()
    except Exception as e:  # noqa: BLE001
        pytest.skip(str(e))
    aid = ids.new_id("authority")
    seen, errors = [], []

    def init():
        try:
            seen.append(RedisStore(c, aid, create=True).run(lambda t: t.meta()))
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))
    ts = [threading.Thread(target=init) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    try:
        assert not errors, errors
        assert len({(m["store_id"], m["generation"]) for m in seen}) == 1     # one identity, not several
    finally:
        for k in c.scan_iter("{gw:" + aid + "}*"):
            c.delete(k)


def test_p1_an_authority_refuses_a_store_bootstrapped_under_another_policy(make_store, client):
    store = make_store()
    Authority(store, POLICY).bootstrap("root")
    other = Policy(domain="test", administers={"test.admin": {"test.admin", "test.runner", "test.ns-admin", "test.viewer", "test.root"}},
                   bootstrap_role="test.admin", version="other/1")
    with pytest.raises(ValueError, match="policy"):
        Authority(RedisStore(client, store.authority_id), other)


def test_redis_failure_model_a_foreign_key_is_reported_not_ignored():
    """MULTI/EXEC does not roll back a command that fails inside it (documented in store.py):
    a key of this authority written by someone else with another type makes the commit fail
    loudly - Unavailable - never silently."""
    try:
        c = redis_client()
    except Exception as e:  # noqa: BLE001
        pytest.skip(str(e))
    from grundwerk.store import Unavailable
    aid = ids.new_id("authority")
    try:
        a = Authority(RedisStore(c, aid, create=True), POLICY)
        _, admin = a.bootstrap("root")
        c.set("{gw:" + aid + "}:t:groups", "not a hash")          # foreign write, wrong type
        with pytest.raises(Unavailable):
            a.create_group(admin, "g", "ns-a")
    finally:
        for k in c.scan_iter("{gw:" + aid + "}*"):
            c.delete(k)


# ---------------------------------------------------------------- redis-first brief (2026-12-12)

def test_known_damage_is_refused_before_anything_is_written(auth, client):
    """A foreign-typed key among those a commit would write: refused inside the WATCH - nothing of
    the change is applied (EXEC would not roll back the commands before the failing one)."""
    from grundwerk.store import Unavailable
    pid = auth.create_principal(auth.admin, "human", "x")
    log_before = len(auth.log(auth.admin))
    damaged = auth.store.k.index(f"grants_of:{pid}")
    client.set(damaged, "not a set")
    with pytest.raises(Unavailable, match="store damaged"):
        auth.grant(auth.admin, pid, "test.runner", NS_A)
    client.delete(damaged)                                                  # to read the store again
    assert all(g["subject"] != pid for g in auth.export(auth.admin)["grants"])   # no grant record written
    assert len(auth.log(auth.admin)) == log_before                          # no log entry, no revision


def test_an_ambiguous_commit_is_reported_and_may_have_been_applied(auth, monkeypatch):
    """The connection drops after EXEC was sent: Unavailable - and the change may be in. Documented:
    re-read before retrying a non-idempotent operation."""
    import redis
    from grundwerk.store import Unavailable
    real = redis.client.Pipeline.execute

    def lost_reply(self, *a, **k):
        real(self, *a, **k)                                   # EXEC reached Redis...
        raise redis.ConnectionError("connection lost after EXEC")   # ...its reply did not reach us
    monkeypatch.setattr(redis.client.Pipeline, "execute", lost_reply)
    with pytest.raises(Unavailable):
        auth.create_group(auth.admin, "maybe", "ns-a")
    monkeypatch.setattr(redis.client.Pipeline, "execute", real)
    assert any(g["name"] == "maybe" for g in auth.export(auth.admin)["groups"])   # it was applied


def test_export_log_and_entity_hashes_need_an_authorized_reader(auth):
    nsa = auth.create_principal(auth.admin, "human", "ns admin")
    auth.grant(auth.admin, nsa, "test.ns-admin", NS_A)
    _, nsa_token = auth.issue_credential(auth.admin, nsa)
    bob = auth.create_principal(auth.admin, "human", "bob", "ns-a")
    _, bob_token = auth.issue_credential(auth.admin, bob)
    for token in (nsa_token, bob_token, "nonsense"):
        with pytest.raises(NotAuthorized):
            auth.export(token)
        with pytest.raises(NotAuthorized):
            auth.log(token)
    assert auth.entity_hash(bob_token, bob) == auth.entity_hash(auth.admin, bob)   # itself, or an administrator
    assert auth.entity_hash(nsa_token, bob)                                       # of its home namespace
    with pytest.raises(NotAuthorized):
        auth.entity_hash(bob_token, nsa)                                          # not someone else's


def test_delegated_credentials_do_not_follow_later_membership_or_reactivation(auth):
    nsa = auth.create_principal(auth.admin, "human", "ns admin")
    auth.grant(auth.admin, nsa, "test.ns-admin", NS_A)
    _, nsa_token = auth.issue_credential(auth.admin, nsa)
    bob = auth.create_principal(nsa_token, "human", "bob", "ns-a")
    _, delegated = auth.issue_credential(nsa_token, bob)
    powerful = auth.create_group(auth.admin, "powerful")
    auth.grant(auth.admin, powerful, "test.admin", INSTALLATION)
    auth.add_member(auth.admin, powerful, bob)                                    # later, by the installation admin
    assert not auth.check(delegated, INSTALLATION, {"test.admin"}).allowed
    assert not auth.check(delegated, NS_A, {"test.admin"}).allowed
    auth.set_status(auth.admin, bob, "disabled")
    auth.set_status(auth.admin, bob, "active")                                    # re-activated
    assert not auth.check(delegated, INSTALLATION, {"test.admin"}).allowed
    _, own = auth.issue_credential(auth.admin, bob)                               # issued by the installation admin:
    assert auth.check(own, INSTALLATION, {"test.admin"}).allowed                       # follows grants (intended)
