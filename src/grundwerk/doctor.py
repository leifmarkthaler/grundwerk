"""grundwerk doctor - reads, never changes. Findings with a severity: error (the authority is not safe
or not usable as configured), warn (works, but below what Grundwerk recommends), ok."""
import os
import time
from typing import Dict, List, Optional

from . import migrations


def _f(check: str, severity: str, detail: str) -> Dict:
    return {"check": check, "severity": severity, "detail": detail}


def examine(client, authority_id: str, data_dir: Optional[str] = None) -> List[Dict]:
    out: List[Dict] = []
    if data_dir:
        mode = os.stat(data_dir).st_mode & 0o777
        out.append(_f("data directory", "ok" if mode == 0o700 else "error", f"{data_dir} mode {oct(mode)}"))
    try:
        client.ping()
    except Exception as e:  # noqa: BLE001
        return out + [_f("redis", "error", f"not reachable: {e}")]
    cfg = {}
    try:
        cfg = client.config_get("*")
    except Exception:  # noqa: BLE001 - an external Redis may forbid CONFIG to this user
        out.append(_f("redis config", "warn", "CONFIG not permitted - persistence settings not visible"))
    if cfg:
        out.append(_f("appendonly", "ok" if cfg.get("appendonly") == "yes" else "error", cfg.get("appendonly", "?")))
        fsync = cfg.get("appendfsync")
        out.append(_f("appendfsync", "ok" if fsync == "always" else "warn",
                      f"{fsync} (Grundwerk recommends always: a revocation must not be lost in a crash)"))
        pol = cfg.get("maxmemory-policy")
        out.append(_f("maxmemory-policy", "ok" if pol == "noeviction" else "error",
                      f"{pol} (authority keys must never be evicted)"))
        out.append(_f("maxmemory", "ok" if cfg.get("maxmemory", "0") != "0" else "warn",
                      cfg.get("maxmemory", "?") + " bytes" + ("" if cfg.get("maxmemory", "0") != "0" else " (unbounded)")))
        out.append(_f("tcp port", "ok" if cfg.get("port") == "0" or not data_dir else "warn",
                      f"port {cfg.get('port')}"))
    try:
        p = client.info("persistence")
        if p.get("aof_enabled"):
            ok = p.get("aof_last_write_status") == "ok" and p.get("aof_last_bgrewrite_status") == "ok"
            out.append(_f("aof status", "ok" if ok else "error",
                          f"last write {p.get('aof_last_write_status')}, last rewrite {p.get('aof_last_bgrewrite_status')}"))
    except Exception:  # noqa: BLE001
        pass
    import json
    raw = client.hgetall("{gw:" + authority_id + "}:meta")
    meta = {(k.decode() if isinstance(k, bytes) else k): json.loads(v) for k, v in raw.items()}
    if not meta:
        return out + [_f("authority", "error", f"{authority_id} is not in this Redis - restore it from a backup")]
    out.append(_f("authority", "ok", f"{authority_id}, store {meta['store_id']}, generation {meta['generation']}"))
    schema = meta.get("schema")
    out.append(_f("schema", "ok" if schema == migrations.CURRENT else "error",
                  f"{schema} (this Grundwerk: {migrations.CURRENT})"))
    if meta.get("migrating"):
        out.append(_f("migration", "error", f"in progress: {meta.get('migration')} - writes are held"))
    if schema == migrations.CURRENT:
        from . import compat
        from .store import RedisStore
        found = compat.scan(RedisStore(client, authority_id))
        out += found or [_f("compatibility", "ok", "no identifiers or names that 0.1.4 would refuse as new input")]
    if meta.get("recovery_required"):
        out.append(_f("recovery", "error", f"restored from a backup (revision {meta['recovery_required']['backup_revision']}) "
                                           f"- serves nothing until `grundwerk recover`"))
    if data_dir:
        last = None
        try:
            with open(os.path.join(data_dir, "backups.json")) as f:
                last = json.load(f).get("last")
        except FileNotFoundError:
            pass
        if not last:
            out.append(_f("backup", "warn", "no backup recorded for this data directory"))
        else:
            age_h = (time.time() - last["created_at"]) / 3600
            out.append(_f("backup", "ok" if age_h < 24 * 7 else "warn",
                          f"last {age_h:.1f} h ago ({last['level']} verified): {last['path']}"))
    return out


def severity(findings: List[Dict]) -> int:
    levels = {f["severity"] for f in findings}
    return 2 if "error" in levels else 1 if "warn" in levels else 0
