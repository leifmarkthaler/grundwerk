"""Storage for one identity authority - SQLite (standalone, stdlib) or Redis (shared,
e.g. Gleitzeit's instance). One interface, one consistency rule:

- `store.run(fn, write)` calls fn(txn) against one consistent state. A write
  transaction's changes, the revision increment and its administrative log entry
  are committed together or not at all.
- SQLite: a read is one read transaction (a snapshot); a write holds the database's
  write lock (BEGIN IMMEDIATE).
- Redis: every write increments the revision in the same MULTI/EXEC as its changes;
  a transaction WATCHes the revision, reads, and commits (or, for a read, only
  validates) - if anything was written meanwhile EXEC fails and fn runs again. Every
  key of an authority shares one hash slot ({gw:<authority>}), so this holds on
  Redis Cluster too.

The logic lives in authority.py once, over this interface - the two backends cannot
diverge in what they decide (tests run the same suite on both).

Records are plain JSON per (table, key); index sets name related keys
(`member_of:<principal>` -> group ids). Store identity: (authority_id, store_id,
generation, revision) - a restored backup must get a new generation before it serves
(`Authority.new_generation`), because a revision alone cannot reveal a rollback."""
import json
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set

from . import ids

SCHEMA = 1


class Unavailable(RuntimeError):
    """The store cannot be read or written - callers fail closed."""


class Conflict(RuntimeError):
    """A Redis transaction kept conflicting with concurrent writes (bounded retries)."""


class Txn:
    """One transaction: reads see the committed state plus this transaction's own writes."""

    def __init__(self, write: bool):
        self.write = write
        self._puts: Dict[tuple, Optional[Dict]] = {}          # (table, key) -> record, None = delete
        self._index: Dict[str, Dict[str, bool]] = {}          # index -> {member: added?}
        self._log: List[Dict] = []
        self.base_revision = 0                                # the revision this transaction read
        self._meta: Dict[str, Any] = {}                       # store identity fields changed (generation)

    # backends implement these three
    def _get(self, table: str, key: str) -> Optional[Dict]: raise NotImplementedError
    def _all(self, table: str) -> Dict[str, Dict]: raise NotImplementedError
    def _members(self, index: str) -> Set[str]: raise NotImplementedError
    def meta(self) -> Dict: raise NotImplementedError

    def get(self, table: str, key: str) -> Optional[Dict]:
        if (table, key) in self._puts:
            return self._puts[(table, key)]
        return self._get(table, key)

    def all(self, table: str) -> Dict[str, Dict]:
        out = self._all(table)
        for (t, k), rec in self._puts.items():
            if t == table:
                if rec is None:
                    out.pop(k, None)
                else:
                    out[k] = rec
        return out

    def members(self, index: str) -> Set[str]:
        out = set(self._members(index))
        for m, added in self._index.get(index, {}).items():
            (out.add if added else out.discard)(m)
        return out

    def _need_write(self):
        if not self.write:
            raise RuntimeError("a read transaction cannot write")

    def put(self, table: str, key: str, record: Dict) -> None:
        self._need_write()
        self._puts[(table, key)] = json.loads(json.dumps(record))

    def delete(self, table: str, key: str) -> None:
        self._need_write()
        self._puts[(table, key)] = None

    def index_add(self, index: str, member: str) -> None:
        self._need_write()
        self._index.setdefault(index, {})[member] = True

    def index_remove(self, index: str, member: str) -> None:
        self._need_write()
        self._index.setdefault(index, {})[member] = False

    def log(self, entry: Dict) -> None:
        self._need_write()
        self._log.append(entry)

    def set_meta(self, name: str, value: Any) -> None:
        self._need_write()
        if name not in ("generation",):
            raise ValueError(f"meta {name!r} is not changeable")
        self._meta[name] = value

    @property
    def changed(self) -> bool:
        return bool(self._puts or self._index or self._meta)


class Store:
    authority_id: str

    def run(self, fn: Callable[[Txn], Any], write: bool = False) -> Any:
        raise NotImplementedError

    def initialize(self, authority_id: str) -> Dict:
        """Create the store's identity, once; opening an existing store checks it."""
        raise NotImplementedError

    def log_entries(self, since_revision: int = 0) -> List[Dict]:
        raise NotImplementedError


def _new_meta(authority_id: str) -> Dict:
    return {"authority_id": authority_id, "store_id": ids.new_id("store"), "generation": ids.new_id("generation"),
            "schema": SCHEMA, "created_at": time.time()}


# ---------------------------------------------------------------- SQLite

class _SqliteTxn(Txn):
    def __init__(self, conn: sqlite3.Connection, write: bool):
        super().__init__(write)
        self.conn = conn

    def _get(self, table, key):
        row = self.conn.execute("SELECT json FROM records WHERE tbl=? AND key=?", (table, key)).fetchone()
        return json.loads(row[0]) if row else None

    def _all(self, table):
        return {k: json.loads(v) for k, v in self.conn.execute("SELECT key, json FROM records WHERE tbl=?", (table,))}

    def _members(self, index):
        return {r[0] for r in self.conn.execute("SELECT member FROM idx WHERE name=?", (index,))}

    def meta(self):
        rows = dict(self.conn.execute("SELECT name, value FROM meta"))
        if not rows:
            return {}
        out = {k: json.loads(v) for k, v in rows.items()}
        return out


class SqliteStore(Store):
    """A file (or ":memory:" for tests). One connection per thread; WAL mode, so a read
    transaction is a snapshot while a writer commits."""

    authority_id: Optional[str]

    def __init__(self, path: str, authority_id: Optional[str] = None, timeout: float = 10.0):
        self.path, self.timeout = path, timeout
        self._local = threading.local()
        self._memory = None
        if path == ":memory:":                     # one shared connection (tests)
            self._memory = self._connect()
            self._lock = threading.Lock()
        with self._conn_ctx() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS records (tbl TEXT, key TEXT, json TEXT, PRIMARY KEY (tbl, key));
                CREATE TABLE IF NOT EXISTS idx (name TEXT, member TEXT, PRIMARY KEY (name, member));
                CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY AUTOINCREMENT, revision INTEGER, json TEXT);
            """)
        self.authority_id = authority_id
        if authority_id:
            self.initialize(authority_id)

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None, check_same_thread=False)
        if self.path != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _conn(self):
        if self._memory is not None:
            return self._memory
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._local.conn = self._connect()
        return conn

    class _Ctx:
        def __init__(self, store):
            self.store = store

        def __enter__(self):
            if self.store._memory is not None:
                self.store._lock.acquire()
            return self.store._conn()

        def __exit__(self, *exc):
            if self.store._memory is not None:
                self.store._lock.release()

    def _conn_ctx(self):
        return self._Ctx(self)

    def initialize(self, authority_id: str) -> Dict:
        def init(txn):
            meta = txn.meta()
            if meta:
                if meta["authority_id"] != authority_id:
                    raise ValueError(f"this store belongs to authority {meta['authority_id']}, not {authority_id}")
                return meta
            return None
        meta = self.run(init)
        if meta is None:
            with self._conn_ctx() as c:
                try:
                    c.execute("BEGIN IMMEDIATE")
                    if not c.execute("SELECT 1 FROM meta").fetchone():
                        for k, v in {**_new_meta(authority_id), "revision": 0}.items():
                            c.execute("INSERT INTO meta VALUES (?, ?)", (k, json.dumps(v)))
                    c.execute("COMMIT")
                except Exception:
                    c.execute("ROLLBACK")
                    raise
            meta = self.run(lambda t: t.meta())
        self.authority_id = authority_id
        return meta

    def run(self, fn, write=False):
        try:
            with self._conn_ctx() as c:
                c.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                try:
                    txn = _SqliteTxn(c, write)
                    txn.base_revision = json.loads(c.execute("SELECT value FROM meta WHERE name='revision'")
                                                   .fetchone()[0]) if txn.meta() else 0
                    result = fn(txn)
                    if write and txn.changed:
                        rev = json.loads(c.execute("SELECT value FROM meta WHERE name='revision'").fetchone()[0]) + 1
                        for (t, k), rec in txn._puts.items():
                            if rec is None:
                                c.execute("DELETE FROM records WHERE tbl=? AND key=?", (t, k))
                            else:
                                c.execute("INSERT OR REPLACE INTO records VALUES (?, ?, ?)", (t, k, json.dumps(rec)))
                        for index, ops in txn._index.items():
                            for m, added in ops.items():
                                if added:
                                    c.execute("INSERT OR IGNORE INTO idx VALUES (?, ?)", (index, m))
                                else:
                                    c.execute("DELETE FROM idx WHERE name=? AND member=?", (index, m))
                        c.execute("UPDATE meta SET value=? WHERE name='revision'", (json.dumps(rev),))
                        for name, value in txn._meta.items():
                            c.execute("UPDATE meta SET value=? WHERE name=?", (json.dumps(value), name))
                        for e in txn._log:
                            c.execute("INSERT INTO log (revision, json) VALUES (?, ?)", (rev, json.dumps({**e, "revision": rev})))
                    c.execute("COMMIT")
                    return result
                except BaseException:
                    c.execute("ROLLBACK")
                    raise
        except sqlite3.Error as e:
            raise Unavailable(f"sqlite: {e}") from e

    def backup(self, path: str) -> None:
        """A consistent copy (SQLite's online backup API). Copying the database file is not
        one: in WAL mode committed data may still be in the -wal file. Restoring a backup
        means opening the copy and calling Authority.new_generation before it serves."""
        try:
            with self._conn_ctx() as c, sqlite3.connect(path) as target:
                c.backup(target)
        except sqlite3.Error as e:
            raise Unavailable(f"sqlite: {e}") from e

    def log_entries(self, since_revision=0):
        with self._conn_ctx() as c:
            return [json.loads(r[0]) for r in
                    c.execute("SELECT json FROM log WHERE revision > ? ORDER BY seq", (since_revision,))]


# ---------------------------------------------------------------- Redis

class _RedisTxn(Txn):
    def __init__(self, pipe, keys: "_Keys", write: bool):
        super().__init__(write)
        self.pipe, self.k = pipe, keys

    def _get(self, table, key):
        v = self.pipe.hget(self.k.table(table), key)
        return json.loads(v) if v else None

    def _all(self, table):
        return {k.decode() if isinstance(k, bytes) else k: json.loads(v)
                for k, v in self.pipe.hgetall(self.k.table(table)).items()}

    def _members(self, index):
        return {m.decode() if isinstance(m, bytes) else m for m in self.pipe.smembers(self.k.index(index))}

    def meta(self):
        raw = self.pipe.hgetall(self.k.meta)
        out = {(k.decode() if isinstance(k, bytes) else k): json.loads(v) for k, v in raw.items()}
        if out:
            out["revision"] = int(self.pipe.get(self.k.rev) or 0)
        return out


class _Keys:
    def __init__(self, authority_id: str, prefix: str = "gw"):
        self.base = "{" + f"{prefix}:{authority_id}" + "}"       # one hash slot per authority
        self.meta, self.rev, self.log = f"{self.base}:meta", f"{self.base}:rev", f"{self.base}:log"

    def table(self, t):
        return f"{self.base}:t:{t}"

    def index(self, i):
        return f"{self.base}:i:{i}"


class RedisStore(Store):
    """`client`: a synchronous redis-py client (grundwerk[redis])."""

    def __init__(self, client, authority_id: str, prefix: str = "gw", retries: int = 50):
        self.client, self.retries = client, retries
        self.k = _Keys(authority_id, prefix)
        self.authority_id = authority_id
        self.initialize(authority_id)

    def initialize(self, authority_id):
        try:
            meta = {k: json.dumps(v) for k, v in _new_meta(authority_id).items()}
            if self.client.hsetnx(self.k.meta, "authority_id", meta["authority_id"]):
                self.client.hset(self.k.meta, mapping=meta)
                self.client.setnx(self.k.rev, 0)
            return self.run(lambda t: t.meta())
        except Exception as e:                       # noqa: BLE001
            if isinstance(e, (ValueError, Unavailable)):
                raise
            raise Unavailable(f"redis: {e}") from e

    def run(self, fn, write=False):
        import redis
        for _ in range(self.retries):
            try:
                with self.client.pipeline() as pipe:
                    pipe.watch(self.k.rev)
                    before = int(pipe.get(self.k.rev) or 0)
                    txn = _RedisTxn(pipe, self.k, write)
                    txn.base_revision = before
                    result = fn(txn)
                    pipe.multi()
                    if write and txn.changed:
                        # EXEC succeeds only if nothing was written since WATCH - so the new
                        # revision is exactly before + 1, and the log entries can carry it
                        rev = before + 1
                        pipe.incr(self.k.rev)
                        for (t, k), rec in txn._puts.items():
                            if rec is None:
                                pipe.hdel(self.k.table(t), k)
                            else:
                                pipe.hset(self.k.table(t), k, json.dumps(rec))
                        for index, ops in txn._index.items():
                            for m, added in ops.items():
                                (pipe.sadd if added else pipe.srem)(self.k.index(index), m)
                        for e in txn._log:
                            pipe.rpush(self.k.log, json.dumps({**e, "revision": rev}))
                        for name, value in txn._meta.items():
                            pipe.hset(self.k.meta, name, json.dumps(value))
                        replies = pipe.execute()
                        if int(replies[0]) != rev:          # cannot happen under WATCH; refuse rather than guess
                            raise Unavailable(f"redis: revision {replies[0]} after {before}")
                    else:
                        pipe.get(self.k.rev)              # a read: EXEC only validates the WATCH
                        pipe.execute()
                    return result
            except redis.WatchError:
                continue
            except (redis.ConnectionError, redis.TimeoutError, redis.ResponseError) as e:
                raise Unavailable(f"redis: {e}") from e
        raise Conflict(f"no consistent state after {self.retries} attempts")

    def log_entries(self, since_revision=0):
        out = [json.loads(v) for v in self.client.lrange(self.k.log, 0, -1)]
        return [e for e in out if e["revision"] > since_revision]
