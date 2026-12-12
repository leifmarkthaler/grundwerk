"""Schema versions and migrations (A2; docs/design/server-draft.md 4 and 8.5): refusal of other
schemas, exclusive mode, a verified backup before any change, resumable steps; the logical backup
and its restore. Real migrations do not exist yet (schema 1 is the first) - the tests register a
chain 1 -> 2 -> 3."""
import json
import os

import pytest

from grundwerk import Authority, NotAuthorized, RedisStore, Scope, migrations
from grundwerk.migrations import SchemaError
from grundwerk.store import Migrating

from conftest import POLICY, drop, redis_client

NS_A = Scope(namespace="ns-a")


@pytest.fixture
def chain(monkeypatch):
    """Schema 3: step 1 adds a field to every principal, step 2 to every group - the second fails
    once (an interrupted migration) when told to."""
    state = {"fail_step_2": False, "runs": {1: 0, 2: 0}}

    def step1(txn):
        state["runs"][1] += 1
        for pid, p in txn.all("principals").items():
            txn.put("principals", pid, {**p, "note": "v2"})

    def step2(txn):
        state["runs"][2] += 1
        if state["fail_step_2"]:
            state["fail_step_2"] = False
            raise RuntimeError("interrupted")
        for gid, g in txn.all("groups").items():
            txn.put("groups", gid, {**g, "note": "v3"})
    monkeypatch.setattr(migrations, "STEPS", {1: step1, 2: step2})
    return state


def old_store(make_store):
    """A store at schema 1 with an administrator and one group, made before the upgrade."""
    store = make_store()
    a = Authority(store, POLICY)
    _, admin = a.bootstrap("root")
    a.create_group(admin, "g", "ns-a")
    return store, admin


def test_other_schemas_are_refused(make_store, monkeypatch):
    store, _ = old_store(make_store)
    monkeypatch.setattr(migrations, "CURRENT", 2)
    with pytest.raises(SchemaError, match="run `grundwerk migrate`"):
        Authority(store, POLICY)
    monkeypatch.setattr(migrations, "CURRENT", 0)
    with pytest.raises(SchemaError, match="upgrade Grundwerk"):
        Authority(store, POLICY)


def test_a_migration_backs_up_then_steps_then_releases(make_store, monkeypatch, chain, tmp_path):
    store, admin = old_store(make_store)
    monkeypatch.setattr(migrations, "CURRENT", 3)
    a = Authority(store, POLICY, for_migration=True)
    backup = str(tmp_path / "before.tar.gz")
    result = a.migrate(admin, backup)
    assert result["migrated"] and result["from"] == 1 and result["schema"] == 3
    assert oct(os.stat(backup).st_mode & 0o777) == "0o600"
    from grundwerk import archive
    assert archive.verify(backup)["schema"] == 1                         # the backup is of the old schema
    assert result["backup"]["verified"] in ("full", "live")
    b = Authority(store, POLICY)                                        # opens now without for_migration
    exported = b.export(admin)
    assert all(p.get("note") == "v2" for p in store.run(lambda t: t.all("principals")).values())
    assert all(g.get("note") == "v3" for g in exported["groups"])
    ops = [e["op"] for e in b.log(admin)]
    assert ops[-5:] == ["store.migration.begin", "store.migration.backup", "store.migration.step",
                        "store.migration.step", "store.migration.finish"]
    assert b.migrate(admin, str(tmp_path / "again.json")) == {"migrated": False, "schema": 3}
    assert not os.path.exists(tmp_path / "again.json")                  # nothing to do, no backup


def test_an_interrupted_migration_holds_the_store_and_resumes(make_store, monkeypatch, chain, tmp_path):
    store, admin = old_store(make_store)
    monkeypatch.setattr(migrations, "CURRENT", 3)
    a = Authority(store, POLICY, for_migration=True)
    chain["fail_step_2"] = True
    with pytest.raises(RuntimeError, match="interrupted"):
        a.migrate(admin, str(tmp_path / "b.json"))
    meta = store.run(lambda t: t.meta())
    assert meta["migrating"] and meta["schema"] == 2 and meta["migration"]["at"] == 2    # step 1 committed
    with pytest.raises(Migrating):
        a.create_group(admin, "during", "ns-a")                         # writes wait
    assert a.check(admin, NS_A, {"test.admin"}).allowed                     # decisions continue
    result = a.migrate(admin, str(tmp_path / "not-used.json"))          # resume: no second backup
    assert result["schema"] == 3 and result["backup"]["path"] == str(tmp_path / "b.json")
    assert not os.path.exists(tmp_path / "not-used.json")
    assert chain["runs"] == {1: 1, 2: 2}                                # step 1 once, step 2 again
    a.create_group(admin, "after", "ns-a")                              # released


def test_only_installation_administrators_migrate(make_store, monkeypatch, chain, tmp_path):
    store, admin = old_store(make_store)
    a = Authority(store, POLICY)
    pid = a.create_principal(admin, "human", "ns admin")
    a.grant(admin, pid, "test.ns-admin", NS_A)
    _, nsa = a.issue_credential(admin, pid)
    monkeypatch.setattr(migrations, "CURRENT", 3)
    with pytest.raises(NotAuthorized):
        Authority(store, POLICY, for_migration=True).migrate(nsa, str(tmp_path / "x.json"))
    assert not store.run(lambda t: t.meta()).get("migrating")


# ---------------------------------------------------------------- the logical backup

def test_backup_verify_and_restore(make_store, tmp_path):
    store, admin = old_store(make_store)
    path = str(tmp_path / "b.json")
    summary = store.backup_to(path)
    assert summary["keys"] > 5 and store.verify_backup(path)["verified"]
    with pytest.raises(FileExistsError):
        store.backup_to(path)                                           # never overwrites a backup
    other = redis_client(db=14)
    try:
        assert RedisStore.restore_from(other, path) == store.authority_id
        with pytest.raises(ValueError, match="exists here"):
            RedisStore.restore_from(other, path)                        # no silent overwrite
        restored = Authority(RedisStore(other, store.authority_id), POLICY)
        assert restored.export(admin)["principals"] == Authority(store, POLICY).export(admin)["principals"]
        restored.new_generation(admin)                                  # before it serves
    finally:
        drop(other, store.authority_id)


def test_a_changed_backup_or_a_changed_store_is_detected(make_store, tmp_path):
    store, admin = old_store(make_store)
    path = str(tmp_path / "b.json")
    store.backup_to(path)
    doc = json.load(open(path))
    doc["revision"] += 1
    tampered = str(tmp_path / "t.json")
    json.dump(doc, open(tampered, "w"))
    with pytest.raises(ValueError, match="digest"):
        store.verify_backup(tampered)
    Authority(store, POLICY).create_group(admin, "later", "ns-a")         # the store moved on
    with pytest.raises(ValueError, match="keys"):
        store.verify_backup(path)
