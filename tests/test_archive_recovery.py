"""Backup archives, restore and recovery (A3, decision 0010)."""
import json
import os
import shutil
import tarfile

import pytest

from grundwerk import INSTALLATION, Authority, RedisStore, Scope, archive
from grundwerk.recovery import RecoveryError, recover
from grundwerk.store import RecoveryPending

from conftest import POLICY, drop, redis_client

NS_A = Scope(namespace="ns-a")
needs_server = pytest.mark.skipif(not shutil.which("redis-server"), reason="redis-server not on the PATH")


@pytest.fixture
def other():
    """The Redis a backup is restored into (another database of the test server)."""
    c = redis_client(db=14)
    made = []
    yield c, made
    for aid in made:
        drop(c, aid)


@pytest.fixture
def world(auth):
    alice = auth.create_principal(auth.admin, "human", "alice")
    cid, alice_token = auth.issue_credential(auth.admin, alice)
    gid = auth.grant(auth.admin, alice, "test.runner", NS_A)
    return {"auth": auth, "alice": alice, "alice_cred": cid, "alice_token": alice_token, "grant": gid}


# ---------------------------------------------------------------- archives

def test_an_archive_is_protected_complete_and_verifiable(world, tmp_path):
    a = world["auth"]
    out = str(tmp_path / "b.tar.gz")
    summary = archive.create(a.store, out)
    assert summary["authority_id"] == a.authority_id and oct(os.stat(out).st_mode & 0o777) == "0o600"
    with tarfile.open(out) as tar:
        assert sorted(tar.getnames()) == ["manifest.json", "payload.json"]
        manifest = json.loads(tar.extractfile("manifest.json").read())
    assert manifest["policies"]["test"] == POLICY.to_dict() and manifest["restores_into_redis"].startswith(">=")
    assert archive.verify(out)["level"] == "checksum"
    with pytest.raises(FileExistsError):
        archive.create(a.store, out)                                    # never overwrites


@needs_server
def test_full_verification_restores_into_a_throwaway_server(tmp_path):
    """The source is Grundwerk's managed Redis (the local redis-server): a real restore into a
    throwaway server of the same version, the authority opened there."""
    import tempfile
    from grundwerk import ids
    from grundwerk.managed import ManagedRedis
    d = tempfile.mkdtemp(prefix="gw-")
    try:
        with ManagedRedis(os.path.join(d, "src")) as m:
            store = RedisStore(m.client(), ids.new_id("authority"), create=True)
            Authority(store, POLICY).bootstrap("root")
            out = str(tmp_path / "b.tar.gz")
            archive.create(store, out)
        result = archive.verify(out, full=True)
        assert result["level"] == "full" and result["keys"] > 5
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_full_verification_of_a_backup_taken_before_a_migration(tmp_path, monkeypatch):
    """A pre-migration backup is of the older schema by definition - full verification must accept it
    (found by CI on 0.1.0: locally the older redis-server made full verification fall back to live)."""
    import tempfile
    from grundwerk import ids, migrations
    from grundwerk.managed import ManagedRedis
    d = tempfile.mkdtemp(prefix="gw-")
    try:
        with ManagedRedis(os.path.join(d, "src")) as m:              # same redis-server: full is possible
            store = RedisStore(m.client(), ids.new_id("authority"), create=True)
            Authority(store, POLICY).bootstrap("root")
            out = str(tmp_path / "b.tar.gz")
            archive.create(store, out)
        monkeypatch.setattr(migrations, "CURRENT", migrations.CURRENT + 2)   # this code needs a newer schema
        assert archive.verify(out, full=True)["level"] == "full"
    finally:
        shutil.rmtree(d, ignore_errors=True)


@needs_server
def test_full_verification_refuses_an_older_redis_than_the_source(world, tmp_path):
    """Explicit version compatibility: DUMP payloads of a newer Redis may not load into an older one -
    verifying an archive from the test server (Redis 7.4) with a local 7.2 refuses, it does not guess."""
    import redis as redis_py
    from grundwerk.archive import _version
    out = str(tmp_path / "b.tar.gz")
    summary = archive.create(world["auth"].store, out)
    local = _version(os.popen("redis-server --version").read().split("v=")[1].split()[0])
    if local >= _version(summary["redis_version"]):
        pytest.skip("the local redis-server is not older than the test server")
    with pytest.raises(archive.FullVerificationUnavailable, match="older than the archive"):
        archive.verify(out, full=True)        # a limit of this environment, not a finding about the archive


def test_a_changed_archive_is_detected(world, tmp_path):
    out = str(tmp_path / "b.tar.gz")
    archive.create(world["auth"].store, out)
    with tarfile.open(out) as tar:
        manifest = tar.extractfile("manifest.json").read()
        payload = json.loads(tar.extractfile("payload.json").read())
    payload["revision"] += 1
    bad = str(tmp_path / "bad.tar.gz")
    with tarfile.open(bad, "w:gz") as tar:
        import io
        for name, data in (("manifest.json", manifest), ("payload.json", json.dumps(payload).encode())):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match="does not match the manifest"):
        archive.verify(bad)


def test_an_interrupted_backup_leaves_nothing(world, tmp_path, monkeypatch):
    def broken(self, *a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(tarfile.TarFile, "addfile", broken)
    with pytest.raises(OSError):
        archive.create(world["auth"].store, str(tmp_path / "b.tar.gz"))
    assert os.listdir(tmp_path) == []                                    # no archive, no partial file


# ---------------------------------------------------------------- restore

def test_a_restored_authority_serves_nothing_until_recovered(world, tmp_path, other):
    a, (client, made) = world["auth"], other
    out = str(tmp_path / "b.tar.gz")
    archive.create(a.store, out)
    made.append(a.authority_id)
    assert archive.restore(client, out)["recovery_required"]
    restored = Authority(RedisStore(client, a.authority_id), POLICY)    # it opens - and refuses to serve
    d = restored.check(a.admin, INSTALLATION, {"test.admin"})
    assert d.outcome == "unavailable" and "recovery pending" in d.reason
    with pytest.raises(RecoveryPending):
        restored.create_group(a.admin, "g", "ns-a")
    with pytest.raises(RecoveryPending):
        restored.export(a.admin)
    with pytest.raises(ValueError, match="exists here"):
        archive.restore(client, out)                                     # no silent overwrite


def test_an_interrupted_restore_restores_nothing(world, tmp_path, other, monkeypatch):
    import redis
    a, (client, made) = world["auth"], other
    out = str(tmp_path / "b.tar.gz")
    archive.create(a.store, out)
    made.append(a.authority_id)

    def lost(self, *x, **k):
        raise redis.ConnectionError("connection lost before EXEC")
    monkeypatch.setattr(redis.client.Pipeline, "execute", lost)
    with pytest.raises(redis.ConnectionError):
        archive.restore(client, out)
    monkeypatch.undo()
    assert not list(client.scan_iter("{gw:" + a.authority_id + "}*"))   # all keys and the mark, or none


# ---------------------------------------------------------------- recovery

def restored(world, tmp_path, other):
    a, (client, made) = world["auth"], other
    out = str(tmp_path / "b.tar.gz")
    archive.create(a.store, out)
    a.revoke_credential(a.admin, world["alice_cred"])                    # after the backup: revoked ...
    a.revoke_grant(a.admin, world["grant"])                              # ... and a grant taken away
    made.append(a.authority_id)
    archive.restore(client, out)
    return RedisStore(client, a.authority_id)


def test_recovery_rotates_every_credential_and_states_what_comes_back(world, tmp_path, other):
    store = restored(world, tmp_path, other)
    a = world["auth"]
    with pytest.raises(RecoveryError, match="acknowledge"):
        recover(store, str(tmp_path / "h.json"))
    result = recover(store, str(tmp_path / "h.json"), acknowledge_grants=True, reissue=[a.admin_id, world["alice"]])
    assert result["revoked"] >= 2 and not result["kept_credentials"]
    r = Authority(store, POLICY)
    assert r.check(world["alice_token"], NS_A, {"test.runner"}).outcome == "unauthenticated"   # revoked again
    assert r.check(a.admin, INSTALLATION, {"test.admin"}).outcome == "unauthenticated"        # every old one
    handover = json.load(open(tmp_path / "h.json"))
    assert oct(os.stat(tmp_path / "h.json").st_mode & 0o777) == "0o600"
    tokens = {c["principal"]: c["token"] for c in handover["credentials"]}
    assert r.check(tokens[a.admin_id], INSTALLATION, {"test.admin"}).allowed
    # the grant revoked after the backup is back - as acknowledged; an administrator revokes it again
    assert r.check(tokens[world["alice"]], NS_A, {"test.runner"}).allowed
    new_gen = r.check(tokens[a.admin_id], INSTALLATION, {"test.admin"}).store["generation"]
    assert new_gen != a.check(a.admin, INSTALLATION, {"test.admin"}).store["generation"]
    entry = r.log(tokens[a.admin_id])[-1]
    assert entry["op"] == "store.recover" and entry["details"]["grants_acknowledged_as_of_backup"]
    with pytest.raises(RecoveryError, match="no recovery pending"):
        recover(store, str(tmp_path / "h2.json"), acknowledge_grants=True)


def test_an_interrupted_recovery_resumes_with_the_same_handover(world, tmp_path, other, monkeypatch):
    store = restored(world, tmp_path, other)
    a = world["auth"]
    real = RedisStore.run
    calls = {"n": 0}

    def crash_at_phase_2(self, fn, write=False, migration=False, recovery=False):
        if write and recovery and getattr(fn, "__name__", "") == "finish":
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("crashed")
        return real(self, fn, write=write, migration=migration, recovery=recovery)
    monkeypatch.setattr(RedisStore, "run", crash_at_phase_2)
    with pytest.raises(RuntimeError, match="crashed"):
        recover(store, str(tmp_path / "h.json"), acknowledge_grants=True)
    first = json.load(open(tmp_path / "h.json"))
    assert Authority(store, POLICY).check(a.admin, INSTALLATION, {"test.admin"}).outcome == "unavailable"   # still held
    recover(store, str(tmp_path / "h.json"), acknowledge_grants=True)
    token = first["credentials"][0]["token"]
    assert Authority(store, POLICY).check(token, INSTALLATION, {"test.admin"}).allowed    # the handed-over token works


def test_keep_credentials_is_an_explicit_logged_exception(world, tmp_path, other):
    store = restored(world, tmp_path, other)
    a = world["auth"]
    recover(store, str(tmp_path / "h.json"), acknowledge_grants=True, keep_credentials=True)
    r = Authority(store, POLICY)
    assert r.check(world["alice_token"], NS_A, {"test.runner"}).allowed        # the revoked credential is valid again -
    assert r.log(a.admin)[-1]["details"]["kept_credentials"] is True     # which is why it is the logged exception
