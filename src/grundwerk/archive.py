"""Backup archives - the one official Grundwerk backup format, for managed and external Redis
alike (decision 0010). RDB and AOF stay Redis's own persistence.

    backup.tar.gz           0600; written under a temporary name, fsynced, renamed
      manifest.json         archive format, payload format, authority / store / generation /
                            revision, schema, policy and its digest, the source Redis version and
                            the oldest Redis it restores into, SHA-256 of every member
      payload.json          the per-authority backup (store.RedisStore.snapshot): every key in
                            Redis DUMP format, its own digest

Verification has two levels, always reported as such:
- "checksum": the archive's members match the manifest, the payload its own digest;
- "full":     additionally a real restore into a throwaway redis-server, and the authority opened
              there - schema, policy digest, revision and key count must match the manifest.

A restore marks the store `recovery_required` in the same transaction as its keys: a restored
authority serves nothing until `recovery.recover` - restoring brings back what was revoked since.

Archives contain credential verifiers and the whole identity state: store them as protected as
the identity store itself."""
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import time
from typing import Dict, Optional

from .store import RedisStore

ARCHIVE_FORMAT = "grundwerk-archive/1"


def _version(v: str):
    return tuple(int(x) for x in (v or "0").split(".")[:2])


def create(store: RedisStore, output: str) -> Dict:
    """A backup archive of `store` at `output` (which must not exist)."""
    if os.path.exists(output):
        raise FileExistsError(f"{output} exists - a backup never overwrites another")
    doc = store.snapshot()
    meta = doc.pop("_meta")
    payload = json.dumps(doc).encode()
    redis_version = doc["redis_version"]
    manifest = {
        "format": ARCHIVE_FORMAT, "payload_format": doc["format"],
        "authority_id": doc["authority_id"], "store_id": doc["store_id"], "generation": doc["generation"],
        "revision": doc["revision"], "schema": doc["schema"],
        "policies": meta.get("policies") or {},
        "redis_version": redis_version,
        "restores_into_redis": f">= {'.'.join(map(str, _version(redis_version)))}",   # DUMP payloads
        "created_at": time.time(), "keys": len(doc["keys"]),
        "members": {"payload.json": hashlib.sha256(payload).hexdigest()},
    }
    body = json.dumps(manifest, indent=1).encode()
    directory = os.path.dirname(os.path.abspath(output))
    fd, tmp = tempfile.mkstemp(prefix=".grundwerk-backup-", suffix=".partial", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as raw:
            with tarfile.open(fileobj=raw, mode="w:gz") as tar:
                for name, data in (("manifest.json", body), ("payload.json", payload)):
                    info = tarfile.TarInfo(name)
                    info.size, info.mode, info.mtime = len(data), 0o600, int(manifest["created_at"])
                    tar.addfile(info, io.BytesIO(data))
            raw.flush()
            os.fsync(raw.fileno())
        if os.path.exists(output):
            raise FileExistsError(f"{output} appeared meanwhile")
        os.replace(tmp, output)                          # the archive appears complete or not at all
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return {"path": output, **{k: manifest[k] for k in ("authority_id", "generation", "revision", "schema", "keys",
                                                         "redis_version")}}


def _read(path: str):
    with tarfile.open(path, "r:gz") as tar:
        names = set(tar.getnames())
        if names != {"manifest.json", "payload.json"}:
            raise ValueError(f"{path}: unexpected members {sorted(names)}")
        manifest = json.loads(tar.extractfile("manifest.json").read())
        payload = tar.extractfile("payload.json").read()
    return manifest, payload



class FullVerificationUnavailable(RuntimeError):
    """Full verification is impossible in this environment - not a finding about the archive."""

def verify(path: str, full: bool = False, scratch: Optional[str] = None) -> Dict:
    """Check an archive. `full`: also restore it into a throwaway redis-server and open the
    authority there. Returns {"level": "checksum" | "full", ...} - never claims more than it did."""
    manifest, payload = _read(path)
    if manifest.get("format") != ARCHIVE_FORMAT:
        raise ValueError(f"{path}: not a {ARCHIVE_FORMAT} archive")
    if hashlib.sha256(payload).hexdigest() != manifest["members"]["payload.json"]:
        raise ValueError(f"{path}: payload.json does not match the manifest - changed or damaged")
    doc = RedisStore.read_backup(json.loads(payload))                 # its own digest
    for k in ("authority_id", "store_id", "generation", "revision", "schema"):
        if doc[k] != manifest[k]:
            raise ValueError(f"{path}: manifest and payload disagree on {k}")
    result = {"level": "checksum", "authority_id": manifest["authority_id"], "revision": manifest["revision"],
              "schema": manifest["schema"], "keys": manifest["keys"]}
    if not full:
        return result
    from .managed import ManagedRedis
    if not shutil.which("redis-server"):
        raise FullVerificationUnavailable("full verification needs redis-server on the PATH - only the checksum "
                                          "level is possible")
    tmp = tempfile.mkdtemp(prefix="gw-verify-", dir=scratch)
    try:
        with ManagedRedis(os.path.join(tmp, "d"), persistent=False) as m:
            client = m.client()
            if _version(client.info("server")["redis_version"]) < _version(manifest["redis_version"]):
                raise FullVerificationUnavailable("the throwaway redis-server is older than the archive's source Redis")
            RedisStore.restore_from(client, doc)
            store = RedisStore(client, manifest["authority_id"])
            meta = store.run(lambda t: t.meta())
            for k in ("schema", "generation", "revision", "policies"):
                if (meta.get(k) or ({} if k == "policies" else None)) != manifest.get(k):
                    raise ValueError(f"restored {k} {meta.get(k)!r} differs from the manifest's {manifest.get(k)!r}")
            restored_keys = sum(1 for _ in client.scan_iter(match="{gw:" + manifest["authority_id"] + "}:*"))
            if restored_keys != manifest["keys"]:
                raise ValueError(f"restored {restored_keys} keys, the manifest names {manifest['keys']}")
            from .authority import Authority, Policy
            # opens: policies hold and the schema is readable - an older schema too (a backup taken
            # before a migration is of the old schema by definition; a newer one is still refused)
            Authority(store, *[Policy.from_dict(v) for v in manifest["policies"].values()], for_migration=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {**result, "level": "full"}


def verify_live(store: RedisStore, path: str) -> Dict:
    """The archive's checksums, then its keys compared one by one with the live store - for an
    archive just taken of a store that is held (a migration), where nothing can change meanwhile."""
    result = verify(path)
    _, payload = _read(path)
    import base64
    saved = {e["key"]: base64.b64decode(e["dump"]) for e in json.loads(payload)["keys"]}

    def read(txn):
        keys = sorted(k.decode() for k in txn.pipe.scan_iter(match=store.k.base + ":*", count=500))
        return {k: txn.pipe.dump(k) for k in keys}
    live = store.run(read)
    if set(live) != set(saved) or any(live[k] != saved[k] for k in live):
        raise ValueError("the archive does not equal the live store")
    return {**result, "level": "live"}


def verify_best(store: RedisStore, path: str) -> Dict:
    """Full verification where possible, else the live comparison - and say which. Falls back only
    when full verification is impossible *here* (no redis-server, an older one, it cannot start);
    an archive whose payloads do not restore or do not match fails - it must block a migration."""
    from .managed import ManagedError
    try:
        return verify(path, full=True)
    except (FullVerificationUnavailable, ManagedError) as e:
        return {**verify_live(store, path), "full_not_possible": str(e)}


def restore(client, path: str, replace: bool = False, clock=time.time) -> Dict:
    """Restore an archive into `client`'s Redis, marked `recovery_required` in the same transaction:
    the authority answers nothing but recovery until `recovery.recover`. Checks the archive first
    (checksum level) and the Redis version."""
    verify(path)
    manifest, payload = _read(path)
    server = client.info("server")["redis_version"]
    if _version(server) < _version(manifest["redis_version"]):
        raise ValueError(f"this Redis ({server}) is older than the archive's source ({manifest['redis_version']}) - "
                         f"its DUMP payloads may not load; restore into {manifest['restores_into_redis']}")
    mark = {"recovery_required": {"backup_revision": manifest["revision"], "backup_generation": manifest["generation"],
                                  "backup_created_at": manifest["created_at"], "restored_at": clock(),
                                  "archive_sha256": hashlib.sha256(open(path, "rb").read()).hexdigest()}}
    aid = RedisStore.restore_from(client, json.loads(payload), replace=replace, mark=mark)
    return {"authority_id": aid, "revision": manifest["revision"], "recovery_required": True}
