"""Heartbeats and observations (milestone B2, decision 0012 amendments 4 and 5) - ephemeral state in
Grundwerk's own Redis, in a key space of its own (`{gwo:<authority>}:*`, another hash slot than the
authority's), with expiry times: never under the authorization revision, never in a backup. Heartbeat
churn therefore never makes an authorization read retry.

    obs = Observations(registry)
    session = obs.start_session(node_token, interval_s=15)
    obs.heartbeat(node_token, session, seq=1, values={"node_time": ..., "memory_free_mb": ...})
    obs.liveness(node_record)   # what discovery shows

- **Sessions**: a node opens a session (authenticated with its own credential); a new session
  supersedes the old one. A heartbeat names its session and a sequence number that must rise;
  expired (no heartbeat within its lifetime) and superseded sessions are rejected, as are replays and
  heartbeats faster than the minimum interval.
- **Freshness** comes from the controller's receipt time, never from the node's clock: fresh while
  the last receipt is younger than `stale_after` (3 x the session's interval), then stale; no
  observation at all: unknown. A node that is not active (disabled, revoked, retired) shows that
  authoritative status - a stale or fresh observation never overrides it.
- Every heartbeat is authenticated against the authority (the node must be active, its credential
  valid) - a revoked node cannot keep reporting."""
import json
import time
from typing import Dict, Optional, Literal

from pydantic import BaseModel, ConfigDict, Field

from . import ids
from .nodes import Registry

MIN_INTERVAL_S = 1.0
MAX_INTERVAL_S = 600.0


class HeartbeatRejected(ValueError):
    pass


class SessionExpired(HeartbeatRejected):
    pass


class SessionSuperseded(HeartbeatRejected):
    pass


class Replayed(HeartbeatRejected):
    pass


class RateLimited(HeartbeatRejected):
    pass


class Values(BaseModel):
    """What a heartbeat reports - basic host facts; typed, unknown fields refused, NaN and infinity
    refused (these values feed admission later)."""
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    node_time: float
    scope: Optional[Literal["host", "container"]] = None    # what the values describe (decision 0015)
    memory_total_mb: Optional[int] = Field(default=None, ge=0)
    cpus: Optional[float] = Field(default=None, ge=0)
    uptime_s: Optional[float] = Field(default=None, ge=0)
    load_1m: Optional[float] = Field(default=None, ge=0)
    memory_free_mb: Optional[int] = Field(default=None, ge=0)
    disk_free_mb: Optional[int] = Field(default=None, ge=0)


_BEAT = """
local s = redis.call('HGETALL', KEYS[1])
if #s == 0 then return 'expired' end
local session = {}
for i = 1, #s, 2 do session[s[i]] = s[i + 1] end
if session['id'] ~= ARGV[1] then return 'superseded' end
if tonumber(ARGV[2]) <= tonumber(session['seq']) then return 'replayed' end
if tonumber(ARGV[3]) - tonumber(session['received_at']) < tonumber(ARGV[6]) then return 'rate' end
redis.call('HSET', KEYS[1], 'seq', ARGV[2], 'received_at', ARGV[3])
redis.call('EXPIRE', KEYS[1], ARGV[5])
redis.call('SET', KEYS[2], ARGV[4], 'EX', ARGV[5])
return 'ok'
"""


class Observations:
    def __init__(self, registry: Registry, clock=None):
        self.reg = registry
        self.store = registry.a.store
        self.client = self.store.client
        self.clock = clock or registry.a.clock or time.time
        self.base = "{gwo:" + registry.a.authority_id + "}"

    def _session_key(self, node_id: str) -> str:
        return f"{self.base}:session:{node_id}"

    def _obs_key(self, node_id: str) -> str:
        return f"{self.base}:obs:{node_id}"

    def _node(self, token: str) -> str:
        """The node behind a token - active, credential valid (an authority read)."""
        def read(txn):
            _, p, _ = self.reg._node_actor(txn, token)
            return p["id"]
        return self.store.run(read)

    def start_session(self, token: str, interval_s: float = 15.0) -> Dict:
        if not MIN_INTERVAL_S <= interval_s <= MAX_INTERVAL_S:
            raise ValueError(f"interval_s between {MIN_INTERVAL_S} and {MAX_INTERVAL_S}")
        node_id = self._node(token)
        session = {"id": ids.new_id("session"), "node": node_id, "interval_s": interval_s, "seq": 0,
                   "started_at": self.clock(), "received_at": 0}
        ttl = int(max(30, 10 * interval_s))
        pipe = self.client.pipeline(transaction=True)
        pipe.delete(self._session_key(node_id))                  # a new session supersedes the old one
        pipe.hset(self._session_key(node_id), mapping={k: str(v) for k, v in session.items()})
        pipe.expire(self._session_key(node_id), ttl)
        pipe.execute()
        return {"session": session["id"], "node": node_id, "interval_s": interval_s, "expires_after_s": ttl}

    def heartbeat(self, token: str, session_id: str, seq: int, values: Dict) -> Dict:
        if not isinstance(seq, int) or seq < 1:
            raise HeartbeatRejected("seq: a positive, rising integer")
        v = Values(**values).model_dump()
        node_id = self._node(token)
        now = self.clock()
        raw = self.client.hget(self._session_key(node_id), "interval_s")
        interval = float(raw) if raw else 15.0
        ttl = int(max(30, 10 * interval))
        record = json.dumps({"node": node_id, "session": session_id, "seq": seq, "received_at": now,
                             "interval_s": interval, "values": v})
        min_gap = min(MIN_INTERVAL_S, interval / 2)
        verdict = self.client.eval(_BEAT, 2, self._session_key(node_id), self._obs_key(node_id),
                                   session_id, seq, repr(now), record, ttl, repr(min_gap))
        verdict = verdict.decode() if isinstance(verdict, bytes) else verdict
        if verdict != "ok":
            raise {"expired": SessionExpired("the session expired - start a new one"),
                   "superseded": SessionSuperseded("a newer session replaced this one"),
                   "replayed": Replayed("seq must rise - a replayed or reordered heartbeat"),
                   "rate": RateLimited(f"heartbeats at most every {min_gap:g} s")}[verdict]
        return {"accepted": True, "received_at": now}

    def liveness(self, node: Dict) -> Dict:
        """For discovery: the authoritative status first; for an active node, freshness from the
        controller's receipt time."""
        if node["status"] != "active":
            return {"state": node["status"], "observation": None}
        raw = self.client.get(self._obs_key(node["id"]))
        if not raw:
            return {"state": "unknown", "observation": None}
        o = json.loads(raw)
        age = self.clock() - o["received_at"]
        stale_after = 3 * o["interval_s"]
        return {"state": "fresh" if age <= stale_after else "stale", "age_s": round(age, 3),
                "stale_after_s": stale_after, "received_at": o["received_at"],
                "observation": {"values": o["values"], "seq": o["seq"],
                                "node_time_note": "reported by the node, not attested"}}
