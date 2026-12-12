"""Provisioning (A5): atomic, restartable, the legacy token migrated without new authority."""
import json
import os
import secrets

import pytest

from grundwerk import INSTALLATION, Authority, RedisStore, Scope
from grundwerk.provision import ProvisionError, consume, owner, provision, read_handover

from conftest import POLICY

NS_A = Scope(namespace="ns-a")
OLD_TOKEN = secrets.token_urlsafe(32)          # like Gleitzeit's installation token today


def test_provisioning_creates_admin_service_and_legacy_credential(make_store, tmp_path):
    store = make_store()
    handover = str(tmp_path / "h.json")
    result = provision(store, handover, policy=POLICY, legacy_token=OLD_TOKEN, owner="gz_installation_1",
                       data_dir=str(tmp_path))
    assert result["state"] == "created" and oct(os.stat(handover).st_mode & 0o777) == "0o600"
    tokens = read_handover(handover)
    a = Authority(store, POLICY)
    admin, service = tokens["admin"]["token"], tokens["service"]["token"]
    assert a.check(admin, INSTALLATION, {"grundwerk.admin"}).allowed
    assert a.check(admin, INSTALLATION, {"test.admin"}).allowed
    # the service decides, administers nothing
    assert not a.check(service, INSTALLATION, {"test.admin"}).allowed
    assert a.decide_for(service, admin, NS_A, {"test.admin"}).allowed
    # the legacy token: today's application capability, nothing more
    assert a.check(OLD_TOKEN, INSTALLATION, {"test.admin"}).allowed
    assert not a.check(OLD_TOKEN, INSTALLATION, {"grundwerk.admin"}).allowed
    legacy = next(c for c in a.export(admin)["credentials"] if c.get("legacy"))
    assert legacy["deprecated"] and legacy["principal_id"] == result["legacy"]
    assert a.whoami(OLD_TOKEN)["kind"] == "service"
    assert owner(str(tmp_path))["provisioned_by"] == "gz_installation_1"
    # rotating it away: revoke like any credential
    a.revoke_credential(admin, legacy["id"])
    assert a.check(OLD_TOKEN, INSTALLATION, {"test.admin"}).outcome == "unauthenticated"
    assert consume(handover)["admin"]["token"] == admin and not os.path.exists(handover)


def test_a_crash_between_the_phases_is_completed_by_a_rerun(make_store, tmp_path, monkeypatch):
    store = make_store()
    handover = str(tmp_path / "h.json")
    real = RedisStore.run

    def crash_once(self, fn, write=False, **kw):
        if write and getattr(fn, "__name__", "") == "tx" and not crash_once.done:
            crash_once.done = True
            raise RuntimeError("crashed before the commit")
        return real(self, fn, write=write, **kw)
    crash_once.done = False
    monkeypatch.setattr(RedisStore, "run", crash_once)
    with pytest.raises(RuntimeError):
        provision(store, handover, policy=POLICY, legacy_token=OLD_TOKEN)
    planned = read_handover(handover)                                   # the file exists, the store is empty
    assert not store.run(lambda t: t.all("principals"))
    assert provision(store, handover, policy=POLICY, legacy_token=OLD_TOKEN)["state"] == "created"
    assert read_handover(handover) == planned                           # the same ids and tokens
    assert provision(store, handover, policy=POLICY, legacy_token=OLD_TOKEN)["state"] == "already"
    assert Authority(store, POLICY).check(planned["admin"]["token"], INSTALLATION, {"grundwerk.admin"}).allowed


def test_nothing_else_can_initialize_it_again(make_store, tmp_path):
    store = make_store()
    provision(store, str(tmp_path / "h.json"), policy=POLICY)
    with pytest.raises(ProvisionError, match="already initialized"):
        provision(store, str(tmp_path / "other.json"), policy=POLICY)
    bootstrapped = make_store()
    Authority(bootstrapped, POLICY).bootstrap("root")
    with pytest.raises(ProvisionError, match="already initialized"):
        provision(bootstrapped, str(tmp_path / "third.json"), policy=POLICY)


def test_an_infrastructure_only_provisioning(make_store, tmp_path):
    store = make_store()
    result = provision(store, str(tmp_path / "h.json"))
    assert "service" not in result
    token = read_handover(str(tmp_path / "h.json"))["admin"]["token"]
    assert Authority(store).check(token, INSTALLATION, {"grundwerk.admin"}).allowed
    with pytest.raises(ProvisionError, match="belongs to an application"):
        provision(make_store(), str(tmp_path / "x.json"), legacy_token=OLD_TOKEN)


def test_a_legacy_token_is_not_accepted_as_a_grundwerk_token_and_short_ones_are_refused(make_store, tmp_path):
    store = make_store()
    provision(store, str(tmp_path / "h.json"), policy=POLICY, legacy_token=OLD_TOKEN)
    a = Authority(store, POLICY)
    assert a.check("gw." + OLD_TOKEN, INSTALLATION, {"test.admin"}).outcome == "unauthenticated"
    assert a.check(OLD_TOKEN[:-1], INSTALLATION, {"test.admin"}).outcome == "unauthenticated"
    with pytest.raises(ProvisionError, match="16 to 512"):
        provision(make_store(), str(tmp_path / "y.json"), policy=POLICY, legacy_token="short")
