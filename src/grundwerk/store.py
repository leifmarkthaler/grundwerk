"""Storage for one identity authority - Redis, Grundwerk's own instance (decisions 0005-0007):
authoritative, persistent (AOF, noeviction, no TTL on authority keys - docs/identity.md).

- `store.run(fn, write)` calls fn(txn) against one consistent state. Every write increments the
  revision in the same MULTI/EXEC as its changes and its log entries; a transaction WATCHes the
  revision, reads, and commits (or, for a read, only validates) - if anything was written meanwhile
  EXEC fails and fn runs again. Every key of an authority shares one hash slot ({gw:<authority>}),
  so this holds on Redis Cluster too.
- The limits: MULTI/EXEC is atomic against concurrent clients, not against a command failing inside
  EXEC (Redis has no rollback) - which happens only if something else wrote a key of this authority
  with another type. Every key a commit writes is type-checked inside the WATCH first: known damage
  is refused before anything is written ("store damaged"); a failure inside EXEC regardless is
  reported as Unavailable, never ignored. And a commit whose EXEC reply is lost (the connection
  drops after sending it) is ambiguous - it may have been applied: reported as Unavailable; re-read
  before retrying an operation that is not idempotent. Keep an authority's keys to Grundwerk alone.

The logic lives in authority.py over this interface (a narrow one - for tests and a future backend,
not a multi-database framework). Records are plain JSON per (table, key); index sets name related
keys (`member_of:<principal>` -> group ids). Store identity: (authority_id, store_id, generation,
revision) - a restored backup must get a new generation before it serves
(`Authority.new_generation`), because a revision alone cannot reveal a rollback."""
import json
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set

from . import ids

class Unavailable(RuntimeError):
    """The store cannot be read or written - callers fail closed."""
    decision = None          # the client: an `unavailable` decision the answer carried, when there was one


class Missing(Unavailable):
    """The authority's store is not in this Redis - opening never creates one."""


class RecoveryPending(Unavailable):
    """A restored store serves nothing until it is recovered (recovery.recover)."""


class Migrating(Unavailable):
    """A migration holds the store: writes wait until it is finished (reads continue)."""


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
        if name not in ("generation", "policies", "schema", "migrating", "migration",
                        "bootstrap_admin", "recovery_required", "recovery_progress"):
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
    from . import migrations                     # a new store starts at the current schema
    return {"authority_id": authority_id, "store_id": ids.new_id("store"), "generation": ids.new_id("generation"),
            "schema": migrations.CURRENT, "created_at": time.time()}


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
            out.update(self._meta)                     # this transaction's own changes, as for records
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

    def __init__(self, client, authority_id: str, prefix: str = "gw", retries: int = 50, create: bool = False):
        """Open an existing authority's store - or, with create=True, create it if it does not
        exist. Opening never creates: a store that should be there and is not (a Redis started
        without its data) is an error, never a fresh empty authority."""
        self.client, self.retries = client, retries
        self.k = _Keys(authority_id, prefix)
        self.authority_id = authority_id
        if create:
            self.initialize(authority_id)
        else:
            self.open(authority_id)

    _INIT = """
    if redis.call('EXISTS', KEYS[1]) == 0 then
      redis.call('HSET', KEYS[1], unpack(ARGV))
      redis.call('SET', KEYS[2], 0)
    end
    return redis.call('HGET', KEYS[1], 'authority_id')
    """

    def open(self, authority_id):
        """Check that this authority's store exists and is this authority's."""
        import redis
        try:
            owner = self.client.hget(self.k.meta, "authority_id")
        except (redis.ConnectionError, redis.TimeoutError, redis.ResponseError) as e:
            raise Unavailable(f"redis: {e}") from e
        if owner is None:
            raise Missing(f"no store for authority {authority_id} in this Redis - restore it from a backup; "
                          f"a new authority is created only by `grundwerk init`")
        if json.loads(owner) != authority_id:
            raise ValueError(f"this store belongs to authority {json.loads(owner)}, not {authority_id}")
        return self.run(lambda t: t.meta())

    def initialize(self, authority_id):
        """Create the store's identity or check it - one script, atomic: concurrent initializers
        all see the same identity."""
        import redis
        args = [x for k, v in _new_meta(authority_id).items() for x in (k, json.dumps(v))]
        try:
            owner = json.loads(self.client.eval(self._INIT, 2, self.k.meta, self.k.rev, *args))
        except (redis.ConnectionError, redis.TimeoutError, redis.ResponseError) as e:
            raise Unavailable(f"redis: {e}") from e
        if owner != authority_id:
            raise ValueError(f"this store belongs to authority {owner}, not {authority_id}")
        return self.run(lambda t: t.meta())

    def run(self, fn, write=False, migration=False, recovery=False):
        """`migration` / `recovery`: this write is a migration's or a recovery's own - allowed
        while the store is held for it."""
        import redis
        for _ in range(self.retries):
            try:
                with self.client.pipeline() as pipe:
                    pipe.watch(self.k.rev)
                    before = int(pipe.get(self.k.rev) or 0)
                    txn = _RedisTxn(pipe, self.k, write)
                    txn.base_revision = before
                    result = fn(txn)
                    if write and txn.changed:
                        meta = txn.meta()
                        if not recovery and meta.get("recovery_required"):
                            raise RecoveryPending("restored from a backup - recover it first (grundwerk recover)")
                        if not migration and meta.get("migrating"):
                            raise Migrating("a migration is running - writes wait until it has finished")
                        self._check_types(pipe, txn)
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

    def _check_types(self, pipe, txn: Txn) -> None:
        """Every key the commit will write has the type Grundwerk gives it (or does not exist yet) -
        checked inside the WATCH, before MULTI: a key written by something else with another type
        would make a command fail inside EXEC, and EXEC does not roll back the others. Refusing
        here keeps known damage from turning into a half-applied change."""
        expected = {self.k.rev: "string", self.k.log: "list", self.k.meta: "hash"}
        expected.update({self.k.table(t): "hash" for t, _ in txn._puts})
        expected.update({self.k.index(i): "set" for i in txn._index})
        for key, kind in expected.items():
            got = pipe.type(key)
            got = got.decode() if isinstance(got, bytes) else got
            if got not in (kind, "none"):
                raise Unavailable(f"store damaged: {key} is a {got}, not a {kind} - restore it")

    # ------------------------------------------------------------ logical backup of one authority

    BACKUP_FORMAT = "grundwerk-backup/1"

    def snapshot(self) -> Dict:
        """The backup document (with its digest) in memory - every key of this authority, read in
        one state validated by the WATCH."""
        import base64

        def read(txn):
            pipe = txn.pipe
            keys = sorted(k.decode() for k in pipe.scan_iter(match=self.k.base + ":*", count=500))
            return {"keys": [{"key": k, "dump": base64.b64encode(pipe.dump(k)).decode()} for k in keys],
                    "meta": txn.meta()}
        snap = self.run(read)
        body = {"format": self.BACKUP_FORMAT, "authority_id": self.authority_id,
                "revision": snap["meta"]["revision"], "generation": snap["meta"]["generation"],
                "store_id": snap["meta"]["store_id"], "schema": snap["meta"].get("schema"),
                "redis_version": self.client.info("server").get("redis_version"),
                "created_at": time.time(), "keys": snap["keys"]}
        from .hashing import digest
        return {**body, "digest": digest("grundwerk:backup:v1", body), "_meta": snap["meta"]}

    def backup_to(self, path: str) -> Dict:
        """The snapshot into a new file (created exclusively, mode 0600, fsynced). The payloads
        are Redis DUMP format: restore into the same or a newer Redis version."""
        import os
        doc = self.snapshot()
        doc.pop("_meta")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f)
            f.flush()
            os.fsync(f.fileno())
        return {k: doc[k] for k in ("authority_id", "revision", "generation", "schema", "digest")} | \
            {"keys": len(doc["keys"]), "path": path}

    @staticmethod
    def read_backup(path: str) -> Dict:
        """A backup file, its digest checked - ValueError if it was changed or is not one."""
        from .hashing import digest
        if isinstance(path, dict):
            doc = path
        else:
            with open(path) as f:
                doc = json.load(f)
        if doc.get("format") != RedisStore.BACKUP_FORMAT:
            raise ValueError(f"{path}: not a {RedisStore.BACKUP_FORMAT} file")
        body = {k: v for k, v in doc.items() if k not in ("digest", "_meta")}
        if digest("grundwerk:backup:v1", body) != doc.get("digest"):
            raise ValueError(f"{path}: the digest does not match - the file was changed or is damaged")
        prefix = "{gw:" + doc["authority_id"] + "}"
        if any(not e["key"].startswith(prefix) for e in doc["keys"]):
            raise ValueError(f"{path}: holds keys of another authority")
        return doc

    def verify_backup(self, path: str) -> Dict:
        """The backup equals this authority's current keys, key by key (call it while writes are
        held - during a migration - or right after taking it)."""
        import base64
        doc = self.read_backup(path)
        if doc["authority_id"] != self.authority_id:
            raise ValueError("the backup is of another authority")

        def read(txn):
            pipe = txn.pipe
            keys = sorted(k.decode() for k in pipe.scan_iter(match=self.k.base + ":*", count=500))
            return {k: pipe.dump(k) for k in keys}
        live = self.run(read)
        saved = {e["key"]: base64.b64decode(e["dump"]) for e in doc["keys"]}
        if set(live) != set(saved):
            raise ValueError(f"the backup has {len(saved)} keys, the store {len(live)}")
        differ = [k for k in live if live[k] != saved[k]]
        if differ:
            raise ValueError(f"{len(differ)} keys differ from the backup (first: {differ[0]})")
        return {"verified": True, "keys": len(saved), "revision": doc["revision"], "digest": doc["digest"]}

    @staticmethod
    def restore_from(client, path, replace: bool = False, mark: Optional[Dict] = None) -> str:
        """Restore one authority's keys from a backup (a file path, or a document already read and
        checked). Refuses to overwrite an existing authority unless `replace`. `mark`: meta fields
        set in the same transaction (a restored store is marked for recovery - archive.py).

        Atomic, also when a DUMP payload cannot load: MULTI/EXEC does not roll back a failing
        command, so the payloads are first RESTOREd into temporary keys (same hash slot) and checked;
        only then one transaction - guarded by WATCH on everything it touches - deletes the old keys
        and RENAMEs the temporary ones into place, commands that cannot fail on keys that exist.
        A failure before that leaves the existing authority untouched and removes the temporary keys."""
        import base64
        import secrets as _secrets
        doc = RedisStore.read_backup(path) if isinstance(path, str) else path
        base = "{gw:" + doc["authority_id"] + "}"
        for stale in client.scan_iter(match=base + "~restore-*", count=500):     # an earlier, interrupted restore
            client.delete(stale)
        existing = [k.decode() if isinstance(k, bytes) else k for k in client.scan_iter(match=base + ":*", count=500)]
        if existing and not replace:
            raise ValueError(f"authority {doc['authority_id']} exists here ({len(existing)} keys) - replace=True "
                             f"to overwrite it")
        tmp = f"{base}~restore-{_secrets.token_hex(6)}"
        staged = []
        try:
            for e in doc["keys"]:                                  # phase 1: load and check, outside the authority
                key = e["key"]
                if not key.startswith(base + ":"):
                    raise ValueError(f"backup key {key!r} is not this authority's")
                t = tmp + key[len(base):]
                client.restore(t, 0, base64.b64decode(e["dump"]), replace=True)     # a bad payload raises here
                staged.append((t, key))
            meta_tmp = next((t for t, k in staged if k == base + ":meta"), None)
            if meta_tmp is None or client.type(meta_tmp) not in (b"hash", "hash"):
                raise ValueError("the backup has no authority meta hash")
            with client.pipeline(transaction=True) as pipe:        # phase 2: the cutover
                pipe.watch(*([t for t, _ in staged] + existing))
                pipe.multi()
                for k in existing:
                    pipe.delete(k)
                for t, k in staged:
                    pipe.rename(t, k)
                for name, value in (mark or {}).items():
                    pipe.hset(base + ":meta", name, json.dumps(value))
                pipe.execute()                                     # WatchError if anything moved meanwhile
            staged = []
        finally:
            for t, _ in staged:                                    # not cut over: remove what was staged
                client.delete(t)
        return doc["authority_id"]

    def log_entries(self, since_revision=0):
        out = [json.loads(v) for v in self.client.lrange(self.k.log, 0, -1)]
        return [e for e in out if e["revision"] > since_revision]
