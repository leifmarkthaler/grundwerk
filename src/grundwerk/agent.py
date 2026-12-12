"""The node agent (milestone B4): what runs on an enrolled machine - minimal by decision 0012.

    grundwerk node enroll --bundle bundle.json --data-dir DIR --label h200 [--resources resources.json]
    grundwerk node run --data-dir DIR [--interval 15] [--once]
    grundwerk node rotate --data-dir DIR

DIR (0700) holds: node.json (controller URL, node id, authority id), ca.pem (the CA from the bundle -
the only CA this node trusts for its controller), token (0600), and resources.json - the local
allowlist: exactly the descriptors this node reports. The controller cannot push anything here.

Heartbeats carry basic host facts from the standard library (load, uptime, free memory and disk where
the platform tells them) - no GPU monitoring dependency. Identity is the credential in `token`, not
the hardware: whoever holds that file is this node to the controller - protect it like a key."""
import json
import os
import shutil
import ssl
import time
from typing import Dict, List, Optional

import httpx2


class AgentError(RuntimeError):
    pass


def _write(path: str, data: str, mode: int = 0o600) -> None:
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def _client(url: str, ca_path: str, token: Optional[str] = None) -> httpx2.Client:
    if not url.startswith("https://"):
        raise AgentError("the controller is reached over https only")
    ctx = ssl.create_default_context(cafile=ca_path)      # exactly this CA; hostname verified
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx2.Client(base_url=url, verify=ctx, headers=headers, timeout=httpx2.Timeout(10.0, connect=3.0))


MAX_ANSWER_BYTES = 1024 * 1024      # the controller's answers to a node are small
MAX_ANSWER_NESTING = 32


class _Answer:
    __slots__ = ("status_code", "content")

    def __init__(self, status_code: int, content: bytes):
        self.status_code, self.content = status_code, content


def _request(c: httpx2.Client, method: str, path: str, **kw) -> _Answer:
    """The controller's answer, read up to MAX_ANSWER_BYTES - reading stops once over it (AgentError)."""
    r = c.send(c.build_request(method, path, **kw), stream=True)
    try:
        try:
            declared = int(r.headers.get("content-length", "0"))
        except ValueError:
            declared = 0
        if declared > MAX_ANSWER_BYTES:
            raise AgentError(f"controller answer larger than {MAX_ANSWER_BYTES} bytes")
        data = bytearray()
        for chunk in r.iter_bytes():
            data += chunk
            if len(data) > MAX_ANSWER_BYTES:
                raise AgentError(f"controller answer larger than {MAX_ANSWER_BYTES} bytes")
        return _Answer(r.status_code, bytes(data))
    finally:
        r.close()


def _parse(content: bytes):
    """Bounded and strict: the linear nesting scan, then strict_loads (ValueError; RecursionError too)."""
    from . import hashing
    return hashing.bounded_loads(content, MAX_ANSWER_NESTING)


def _check(r) -> Dict:
    """The controller's answer, bounded, strictly parsed and an object - a malformed one is an
    AgentError, never another exception, and nothing of it is written (GW-015-GPT-01, OUT-F1)."""
    if r.status_code >= 400:
        try:
            body = _parse(r.content)
            msg = body.get("error") if isinstance(body, dict) else None
        except (ValueError, RecursionError):
            msg = None
        raise AgentError(f"controller answered {r.status_code}: {msg if isinstance(msg, str) else 'no error text'}")
    if not r.content:
        return {}
    try:
        body = _parse(r.content)
    except (ValueError, RecursionError) as e:
        raise AgentError(f"controller answered malformed JSON ({e})") from None
    if not isinstance(body, dict):
        raise AgentError("controller answered something other than an object")
    return body


def _strings(out: Dict, *names: str) -> Dict:
    """Fields the agent keeps (a token, its node id, the authority's) - strings, checked before any is written."""
    for n in names:
        if not isinstance(out.get(n), str) or not out[n]:
            raise AgentError(f"controller answer: {n} missing or not a string")
    return out


CGROUP = "/sys/fs/cgroup"


def in_container() -> bool:
    """Capability detection: the runtimes' own markers (Docker, Podman), or an init that says so."""
    return (os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv")
            or bool(os.environ.get("container")))


def _read(path: str) -> Optional[str]:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None


def _container_facts(cgroup: str = CGROUP) -> Dict:
    """Container scope (decision 0015): the container's own limits from its cgroup (v2) - never the
    host's /proc/meminfo or load average, which describe the machine, not this environment."""
    facts: Dict = {"scope": "container"}
    limit, current = _read(os.path.join(cgroup, "memory.max")), _read(os.path.join(cgroup, "memory.current"))
    if limit and limit != "max" and limit.isdigit():
        facts["memory_total_mb"] = int(limit) // (1024 * 1024)
        if current and current.isdigit():
            facts["memory_free_mb"] = max(0, int(limit) - int(current)) // (1024 * 1024)
    cpu = _read(os.path.join(cgroup, "cpu.max"))
    if cpu:
        quota, _, period = cpu.partition(" ")
        if quota != "max" and quota.isdigit() and period.isdigit() and int(period):
            facts["cpus"] = round(int(quota) / int(period), 3)
    return facts                    # no limit readable: unknown - never the host's figures


def _host_facts() -> Dict:
    """Host scope: the machine - psutil where installed (grundwerk[node]: Linux and macOS alike),
    else what /proc tells (Linux)."""
    facts: Dict = {"scope": "host"}
    try:
        import psutil
        vm = psutil.virtual_memory()
        facts.update(memory_total_mb=vm.total // (1024 * 1024), memory_free_mb=vm.available // (1024 * 1024),
                     uptime_s=max(0.0, time.time() - psutil.boot_time()))
        facts["cpus"] = float(psutil.cpu_count() or 0) or None
    except ImportError:
        try:
            with open("/proc/meminfo") as f:
                mem = {line.split(":")[0]: line.split()[1] for line in f}
            facts["memory_total_mb"] = int(mem["MemTotal"]) // 1024
            facts["memory_free_mb"] = int(mem.get("MemAvailable", mem.get("MemFree", 0))) // 1024
            with open("/proc/uptime") as f:
                facts["uptime_s"] = float(f.read().split()[0])
        except (OSError, ValueError, KeyError):
            pass
        facts["cpus"] = float(os.cpu_count() or 0) or None
    try:
        facts["load_1m"] = os.getloadavg()[0]
    except (OSError, AttributeError):
        pass
    return {k: v for k, v in facts.items() if v is not None}


def host_facts(data_dir: str = "/") -> Dict:
    """What a heartbeat reports: host scope when the agent runs natively (recommended - it needs no
    privileges to see the machine), container scope when it runs in a container (then it describes
    only its own environment; it is never given host privileges to see more)."""
    facts = _container_facts() if in_container() else _host_facts()
    facts["node_time"] = time.time()
    try:
        facts["disk_free_mb"] = shutil.disk_usage(data_dir).free // (1024 * 1024)
    except OSError:
        pass
    return facts


class Agent:
    def __init__(self, data_dir: str):
        self.dir = os.path.abspath(data_dir)

    def _path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def state(self) -> Dict:
        with open(self._path("node.json")) as f:
            return json.load(f)

    def token(self) -> str:
        with open(self._path("token")) as f:
            return f.read().strip()

    def resources(self) -> List[Dict]:
        try:
            with open(self._path("resources.json")) as f:
                return json.load(f)
        except FileNotFoundError:
            return []

    def enroll(self, bundle_path: str, label: str, resources: Optional[str] = None) -> Dict:
        if os.path.exists(self._path("token")):
            raise AgentError(f"{self.dir} is enrolled already - a new data directory, or re-enrollment by the "
                             f"administrator")
        with open(bundle_path) as f:
            bundle = json.load(f)
        if bundle.get("format") != "grundwerk-enrollment/1":
            raise AgentError("not a Grundwerk enrollment bundle")
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        os.chmod(self.dir, 0o700)
        _write(self._path("ca.pem"), bundle["ca_pem"], 0o644)
        if resources:
            with open(resources) as f:
                _write(self._path("resources.json"), f.read(), 0o644)
        with _client(bundle["url"], self._path("ca.pem")) as c:
            out = _strings(_check(_request(c, "POST", "/v1/nodes/enroll",
                                           json={"code": bundle["code"], "label": label,
                                                 "descriptors": self.resources()})),
                           "token", "node", "authority_id")
        _write(self._path("token"), out["token"])
        _write(self._path("node.json"), json.dumps({"url": bundle["url"], "node": out["node"],
                                                    "authority_id": out["authority_id"], "label": label}), 0o644)
        return {"node": out["node"], "authority_id": out["authority_id"]}

    def run(self, interval_s: float = 15.0, once: bool = False, beats: Optional[int] = None) -> Dict:
        """Report descriptors (only when changed - the controller decides), open a session, beat."""
        st = self.state()
        sent = 0
        with _client(st["url"], self._path("ca.pem"), self.token()) as c:
            _check(_request(c, "PUT", "/v1/nodes/self/resources", json={"descriptors": self.resources()}))
            session = _strings(_check(_request(c, "POST", "/v1/nodes/self/session", json={"interval_s": interval_s})),
                               "session")["session"]
            seq = 0
            while True:
                seq += 1
                _check(_request(c, "POST", "/v1/nodes/self/heartbeat",
                                json={"session": session, "seq": seq, "values": host_facts(self.dir)}))
                sent += 1
                if once or (beats is not None and sent >= beats):
                    return {"node": st["node"], "heartbeats": sent}
                time.sleep(interval_s)

    def rotate(self, _restart: bool = True) -> Dict:
        """Two phases: the new token persisted (token.new) before it is confirmed; then it replaces
        the old one. A crash in between: rerun - a pending token is confirmed, or rotated again."""
        st = self.state()
        pending = self._path("token.new")
        if not os.path.exists(pending):
            with _client(st["url"], self._path("ca.pem"), self.token()) as c:
                out = _strings(_check(_request(c, "POST", "/v1/nodes/self/rotate")), "token")
            _write(pending, out["token"])
        with open(pending) as f:
            new = f.read().strip()
        with _client(st["url"], self._path("ca.pem"), new) as c:
            r = _request(c, "POST", "/v1/nodes/self/rotate/confirm")
        if r.status_code == 401:
            # read before acting on it (GW-017-GPT-01): only a 401 whose body reads within the limits
            # as a JSON object is the controller's "this credential is not valid" - an unreadable one
            # is an AgentError, token and token.new untouched
            try:
                body = _parse(r.content)
            except (ValueError, RecursionError) as e:
                raise AgentError(f"controller answered 401 with an unreadable body ({e}) - nothing changed") from None
            if not isinstance(body, dict):
                raise AgentError("controller answered 401 without an error object - nothing changed")
        if r.status_code == 401 and _restart:
            # the pending credential is no longer valid (its grace expired, or a newer rotation
            # replaced it) - it was never confirmed, so the current one still works: start over with
            # it. A lost answer to a *successful* confirmation is not this case: then the new token
            # works and confirming again is idempotent.
            os.unlink(pending)
            return self.rotate(_restart=False)
        confirmed = _check(r)
        os.replace(pending, self._path("token"))
        return confirmed
