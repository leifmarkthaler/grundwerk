"""Managed Redis: Grundwerk runs its own redis-server as a child process, private to its data
directory (decisions 0005, 0006, 0009, 0010).

    DIR/                0700, Grundwerk's alone
      redis.conf        generated: no TCP port, a unix socket, AOF with fsync always, noeviction
      redis.password    0600, generated once
      redis.sock        the socket - nothing else learns its path or the password
      redis/            Redis's data (AOF, RDB) - Redis's own persistence, not a Grundwerk backup
      authority.json    which authority lives here (written by init) - checked at every start

The process is replaceable, the data directory is not: a failed start is an error, never a reason
to delete, re-initialize or overwrite anything. Opening a store never creates one (store.Missing)."""
import json
import os
import secrets
import shutil
import subprocess
import time
from typing import Optional

SOCKET_MAX = 100                      # sun_path is 104 bytes on macOS, 108 on Linux


class ManagedError(RuntimeError):
    pass


class ManagedRedis:
    def __init__(self, data_dir: str, maxmemory: str = "256mb", persistent: bool = True):
        self.dir = os.path.abspath(data_dir)
        self.maxmemory, self.persistent = maxmemory, persistent
        self.sock = os.path.join(self.dir, "redis.sock")
        self.proc: Optional[subprocess.Popen] = None
        if len(self.sock) > SOCKET_MAX:
            raise ManagedError(f"the data directory path is too long for a unix socket ({len(self.sock)} > "
                               f"{SOCKET_MAX} characters): {self.sock}")

    # ------------------------------------------------------------ layout

    def prepare(self) -> None:
        """Create the data directory and its generated files if missing; never touches Redis's data."""
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        os.chmod(self.dir, 0o700)
        os.makedirs(os.path.join(self.dir, "redis"), mode=0o700, exist_ok=True)
        pw = os.path.join(self.dir, "redis.password")
        if not os.path.exists(pw):
            fd = os.open(pw, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_urlsafe(32))
        conf = [
            "port 0",                                   # no TCP listener at all
            f"unixsocket {self.sock}",
            "unixsocketperm 700",
            f"dir {os.path.join(self.dir, 'redis')}",
            f"requirepass {self.password}",
            "maxmemory-policy noeviction",              # authority keys are never evicted
            f"maxmemory {self.maxmemory}",
            "protected-mode yes",
            "daemonize no",
            "loglevel notice",
            f"logfile {os.path.join(self.dir, 'redis.log')}",
        ]
        if self.persistent:
            conf += ["appendonly yes", "appendfsync always", "save 900 1"]   # a revocation is not lost in a crash
        else:
            conf += ["appendonly no", 'save ""']                             # throwaway servers (verification)
        path = os.path.join(self.dir, "redis.conf")
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(conf) + "\n")
        os.replace(path + ".tmp", path)

    @property
    def password(self) -> str:
        with open(os.path.join(self.dir, "redis.password")) as f:
            return f.read().strip()

    # ------------------------------------------------------------ process

    def start(self, timeout: float = 15.0) -> None:
        exe = shutil.which("redis-server")
        if not exe:
            raise ManagedError("redis-server is not on the PATH - Redis is Grundwerk's one runtime dependency "
                               "outside Python")
        self.prepare()
        if os.path.exists(self.sock):
            if self._ping():
                raise ManagedError(f"a Redis already serves {self.sock} - another Grundwerk on this data directory?")
            os.unlink(self.sock)                                       # a stale socket of a dead server
        self.proc = subprocess.Popen([exe, os.path.join(self.dir, "redis.conf")], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, start_new_session=True)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise ManagedError(f"redis-server exited with {self.proc.returncode} - see "
                                   f"{os.path.join(self.dir, 'redis.log')}; nothing was changed")
            if self._ping():
                return
            time.sleep(0.05)
        self.stop()
        raise ManagedError(f"redis-server did not answer within {timeout} s")

    def _ping(self) -> bool:
        try:
            return bool(self.client(timeout=1).ping())
        except Exception:  # noqa: BLE001
            return False

    def client(self, timeout: float = 10.0):
        import redis
        return redis.Redis(unix_socket_path=self.sock, password=self.password, socket_timeout=timeout)

    def stop(self, timeout: float = 15.0) -> None:
        """Stop the child: SHUTDOWN (Redis persists and exits), then terminate if needed."""
        if not self.proc or self.proc.poll() is not None:
            return
        try:
            self.client(timeout=5).shutdown(save=self.persistent, nosave=not self.persistent)
        except Exception:  # noqa: BLE001 - shutdown closes the connection; that is expected
            pass
        try:
            self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            self.proc.wait(5)

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    # ------------------------------------------------------------ the authority that lives here

    def authority_file(self) -> str:
        return os.path.join(self.dir, "authority.json")

    def recorded_authority(self) -> Optional[dict]:
        try:
            with open(self.authority_file()) as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    def record_authority(self, meta: dict) -> None:
        if self.recorded_authority():
            raise ManagedError("this data directory already holds an authority")
        fd = os.open(self.authority_file(), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"authority_id": meta["authority_id"], "store_id": meta["store_id"],
                       "created_at": meta.get("created_at")}, f)
            f.flush()
            os.fsync(f.fileno())
