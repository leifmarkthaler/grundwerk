"""Managed Redis (A3, docs/design/server-draft.md 9): Grundwerk's own redis-server, private to its data
directory - and a data directory is never re-initialized because something is missing."""
import os
import shutil
import tempfile

import pytest

from grundwerk import Authority, RedisStore, ids
from grundwerk.managed import ManagedError, ManagedRedis
from grundwerk.store import Missing

from conftest import POLICY

pytestmark = pytest.mark.skipif(not shutil.which("redis-server"), reason="redis-server not on the PATH")


@pytest.fixture
def data_dir():
    d = tempfile.mkdtemp(prefix="gw-")             # short: a unix socket path has ~100 characters
    yield os.path.join(d, "data")
    shutil.rmtree(d, ignore_errors=True)


def test_private_durable_and_no_tcp(data_dir):
    with ManagedRedis(data_dir) as m:
        cfg = m.client().config_get("*")
        assert cfg["port"] == "0" and cfg["appendonly"] == "yes" and cfg["appendfsync"] == "always"
        assert cfg["maxmemory-policy"] == "noeviction" and cfg["unixsocketperm"] == "700"
        assert cfg["requirepass"]
    assert oct(os.stat(data_dir).st_mode & 0o777) == "0o700"
    assert oct(os.stat(os.path.join(data_dir, "redis.password")).st_mode & 0o777) == "0o600"


def test_the_authority_survives_a_restart(data_dir):
    with ManagedRedis(data_dir) as m:
        store = RedisStore(m.client(), ids.new_id("authority"), create=True)
        a = Authority(store, POLICY)
        admin_id, admin = a.bootstrap("root")
        m.record_authority(store.run(lambda t: t.meta()))
    with ManagedRedis(data_dir) as m:                                  # a new process, the same data
        a = Authority(RedisStore(m.client(), store.authority_id), POLICY)
        assert a.whoami(admin)["id"] == admin_id
        assert m.recorded_authority()["authority_id"] == store.authority_id


def test_lost_data_is_an_error_not_an_empty_authority(data_dir):
    with ManagedRedis(data_dir) as m:
        store = RedisStore(m.client(), ids.new_id("authority"), create=True)
        m.record_authority(store.run(lambda t: t.meta()))
    shutil.rmtree(os.path.join(data_dir, "redis"))                     # Redis's data gone
    with ManagedRedis(data_dir) as m:
        with pytest.raises(Missing):
            RedisStore(m.client(), store.authority_id)                 # opening fails ...
        assert m.client().dbsize() == 0                                # ... and wrote nothing
    with pytest.raises(ManagedError, match="already holds"):
        ManagedRedis(data_dir).record_authority({"authority_id": "x", "store_id": "y"})


def test_a_second_server_on_the_same_data_directory_is_refused(data_dir):
    with ManagedRedis(data_dir):
        with pytest.raises(ManagedError, match="already serves"):
            ManagedRedis(data_dir).start()


def test_a_socket_path_that_is_too_long_is_refused():
    with pytest.raises(ManagedError, match="too long"):
        ManagedRedis("/tmp/" + "x" * 120)
