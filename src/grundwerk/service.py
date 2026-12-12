"""The Grundwerk service's process side (A3): one data directory, one service.

    serve(data_dir)            lock, managed Redis, the authority checked, instance.json, run until
                               SIGTERM/SIGINT (A4 adds the API to this process)
    local(data_dir)            a context for commands: the running service's Redis, or - when no
                               service runs - the managed Redis started for the command, under the lock

The lock (`DIR/serve.lock`, an exclusive flock held for the process's life) makes a second service
or a command racing a starting service fail instead of sharing the data. `instance.json` names the
running instance (random id, pid, start time, socket) - what a provisioner checks before it ever
signals a process (docs/design/server-draft.md 8.3). Nothing here deletes or re-initializes data."""
import contextlib
import fcntl
import json
import os
import signal
import threading
import time
from typing import Dict, Iterator, Optional, Tuple

from . import ids
from .managed import ManagedError, ManagedRedis
from .store import RedisStore


class Busy(ManagedError):
    """Another process holds this data directory."""


class Lock:
    def __init__(self, data_dir: str):
        self.path = os.path.join(data_dir, "serve.lock")
        self.fd: Optional[int] = None

    def acquire(self) -> bool:
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        self.fd = fd
        return True

    def release(self) -> None:
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


def instance(data_dir: str) -> Optional[Dict]:
    try:
        with open(os.path.join(data_dir, "instance.json")) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def _write_instance(data_dir: str, info: Dict) -> None:
    path = os.path.join(data_dir, "instance.json")
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(info, f)
    os.replace(path + ".tmp", path)


def open_store(managed: ManagedRedis) -> RedisStore:
    """The authority recorded in the data directory, opened - or why it cannot be."""
    rec = managed.recorded_authority()
    if not rec:
        raise ManagedError(f"no authority in {managed.dir} - grundwerk init --data-dir {managed.dir}")
    store = RedisStore(managed.client(), rec["authority_id"])          # Missing if Redis lost its data
    meta = store.run(lambda t: t.meta())
    if meta["store_id"] != rec["store_id"]:
        raise ManagedError(f"the store in Redis ({meta['store_id']}) is not the one recorded in authority.json "
                           f"({rec['store_id']}) - nothing was changed; restore the right backup")
    return store


@contextlib.contextmanager
def local(data_dir: str) -> Iterator[Tuple[ManagedRedis, RedisStore]]:
    """Redis and the store for a command: the running service's, or started for the command."""
    managed = ManagedRedis(data_dir)
    lock = Lock(data_dir)
    if not lock.acquire():                        # a service runs: use its Redis, start nothing
        if not instance(data_dir):
            raise Busy(f"{data_dir} is locked but no instance is recorded - a service is starting; retry")
        yield managed, open_store(managed)
        return
    try:
        managed.start()
        try:
            yield managed, open_store(managed)
        finally:
            managed.stop()
    finally:
        lock.release()


def init(data_dir: str) -> Dict:
    """A new authority in a new data directory (refused if the directory already holds one)."""
    managed = ManagedRedis(data_dir)
    lock = Lock(data_dir)
    if not lock.acquire():
        raise Busy(f"{data_dir} is in use")
    try:
        if managed.recorded_authority():
            raise ManagedError(f"{data_dir} already holds an authority")
        with managed:
            store = RedisStore(managed.client(), ids.new_id("authority"), create=True)
            meta = store.run(lambda t: t.meta())
            managed.record_authority(meta)
        return {"authority_id": meta["authority_id"], "data_dir": managed.dir}
    finally:
        lock.release()


def _group_id(group) -> Optional[int]:
    if group is None:
        return None
    if isinstance(group, int) or str(group).isdigit():
        return int(group)
    import grp
    return grp.getgrnam(group).gr_gid


def _run_uvicorn(app, **config):
    import uvicorn
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, lifespan="off", **config))
    thread = threading.Thread(target=server.run, name="grundwerk-http", daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.02)
    if not server.started:
        raise ManagedError(f"an HTTP listener did not start ({config.get('uds') or config.get('host')})")
    return server, thread


def _start_node_listener(authority, data_dir: str, listen: str, hostnames):
    """The remote TLS listener for node agents (restricted endpoints - server.create_node_app), with a
    server certificate from the local CA: issued when missing, near expiry or for other hostnames."""
    from . import tls
    from .server import create_node_app
    host, _, port = listen.rpartition(":")
    if not host or not port.isdigit():
        raise ManagedError("--listen HOST:PORT")
    files = tls.server_files(data_dir)
    names = list(hostnames or [host])
    renew = not os.path.exists(files["cert"])
    if not renew:
        import datetime
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(open(files["cert"], "rb").read())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        present = {str(v) for v in san.get_values_for_type(x509.DNSName)} | \
            {str(v) for v in san.get_values_for_type(x509.IPAddress)}
        try:                                 # issued before strict-verification support: reissue
            cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
            strict_ok = True
        except x509.ExtensionNotFound:
            strict_ok = False
        renew = set(names) != present or not strict_ok or \
            cert.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc) < datetime.timedelta(days=30)
    if renew:
        tls.issue_server_certificate(data_dir, names)
    return _run_uvicorn(create_node_app(authority), host=host, port=int(port), ssl_certfile=files["cert"],
                        ssl_keyfile=files["key"])


def _start_api(authority, socket_path: str, group=None, ca_path=None):
    """The HTTP API on a unix socket in a thread of this process (needs grundwerk[server]).
    Mode 0600 (only Grundwerk's own user); with `group`, 0660 for that group - the way a client
    running as another OS user (Gleitzeit) reaches it, while the data directory stays 0700."""
    try:
        import uvicorn
        from .server import create_app
    except ImportError as e:
        raise ManagedError(f"the API needs grundwerk[server] ({e.name} is missing): pip install 'grundwerk[server]' "
                           f"- or serve without the API explicitly (api=False)") from e
    if os.path.exists(socket_path):
        os.unlink(socket_path)                       # ours: the lock is held, so no other service uses it
    config = uvicorn.Config(create_app(authority, ca_path=ca_path), uds=socket_path, log_level="warning",
                            access_log=False, lifespan="off")
    server = uvicorn.Server(config)
    old = os.umask(0o077)                            # the socket is created 0600
    try:
        thread = threading.Thread(target=server.run, name="grundwerk-api", daemon=True)
        thread.start()
        deadline = time.monotonic() + 15
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        os.umask(old)
    if not server.started:
        raise ManagedError("the API did not start")
    gid = _group_id(group)
    if gid is not None:
        try:
            os.chown(socket_path, -1, gid)
        except PermissionError as e:
            server.should_exit = True
            raise ManagedError(f"cannot give the API socket to group {group}: Grundwerk's OS user must be a member "
                               f"of that group (a non-root user can only use its own groups)") from e
        os.chmod(socket_path, 0o660)
    else:
        os.chmod(socket_path, 0o600)
    return server, thread


def serve(data_dir: str, ready=None, stop: Optional[threading.Event] = None, api: bool = True,
          api_socket: Optional[str] = None, api_group=None, listen: Optional[str] = None,
          tls_hostnames=None) -> None:
    """Run the service until SIGTERM/SIGINT (or `stop` is set): managed Redis, the authority checked,
    and - with grundwerk[server] - the HTTP API on DIR/api.sock (0600), or on `api_socket` (outside
    the data directory) for `api_group` (0660) when clients run as other OS users. `ready(info)` is called once
    everything is up and instance.json written."""
    lock = Lock(data_dir)
    if not lock.acquire():
        raise Busy(f"another Grundwerk serves {data_dir} (instance {(instance(data_dir) or {}).get('instance_id')})")
    managed = ManagedRedis(data_dir)
    stop = stop or threading.Event()
    try:
        managed.start()
        http = None
        try:
            store = open_store(managed)
            socket_path = api_socket or os.path.join(managed.dir, "api.sock")
            if api_socket:
                parent = os.path.dirname(os.path.abspath(api_socket))
                os.makedirs(parent, mode=0o750, exist_ok=True)
                gid = _group_id(api_group)
                if gid is not None:
                    os.chown(parent, -1, gid)
                    os.chmod(parent, 0o750)             # the group may reach the socket, list nothing else of ours
            node_listener = None
            if api:
                from .authority import Authority
                ca_path = None
                if listen:
                    node_listener = _start_node_listener(Authority(store), managed.dir, listen, tls_hostnames)
                    ca_path = os.path.join(managed.dir, "tls", "ca.pem")
                http = _start_api(Authority(store), socket_path, api_group, ca_path)
            info = {"instance_id": ids.new_id("generation").replace("gen_", "ins_"), "pid": os.getpid(),
                    "started_at": time.time(), "socket": socket_path if http else None,
                    "authority_id": store.authority_id, "redis_pid": managed.proc.pid if managed.proc else None,
                    "listen": listen if node_listener else None}
            _write_instance(data_dir, info)
            if threading.current_thread() is threading.main_thread():
                for sig in (signal.SIGTERM, signal.SIGINT):
                    signal.signal(sig, lambda *_: stop.set())
            if ready:
                ready(info)
            while not stop.wait(0.5):
                if managed.proc and managed.proc.poll() is not None:
                    raise ManagedError(f"redis-server exited ({managed.proc.returncode}) - stopping; see "
                                       f"{os.path.join(managed.dir, 'redis.log')}")
        finally:
            for running in (http, locals().get("node_listener")):
                if running:
                    running[0].should_exit = True
                    running[1].join(10)
            managed.stop()
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(data_dir, "instance.json"))
    finally:
        lock.release()
