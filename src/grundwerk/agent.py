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


def _check(r) -> Dict:
    if r.status_code >= 400:
        try:
            msg = r.json().get("error")
        except ValueError:
            msg = r.text[:200]
        raise AgentError(f"controller answered {r.status_code}: {msg}")
    return r.json() if r.content else {}


def host_facts() -> Dict:
    """Basic, standard-library facts - None where the platform does not tell."""
    facts: Dict = {"node_time": time.time()}
    try:
        facts["load_1m"] = os.getloadavg()[0]
    except (OSError, AttributeError):
        pass
    try:
        facts["disk_free_mb"] = shutil.disk_usage("/").free // (1024 * 1024)
    except OSError:
        pass
    try:
        with open("/proc/meminfo") as f:
            mem = {line.split(":")[0]: line.split()[1] for line in f}
        facts["memory_free_mb"] = int(mem.get("MemAvailable", mem.get("MemFree", 0))) // 1024
        with open("/proc/uptime") as f:
            facts["uptime_s"] = float(f.read().split()[0])
    except (OSError, ValueError):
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
            out = _check(c.post("/v1/nodes/enroll", json={"code": bundle["code"], "label": label,
                                                         "descriptors": self.resources()}))
        _write(self._path("token"), out["token"])
        _write(self._path("node.json"), json.dumps({"url": bundle["url"], "node": out["node"],
                                                    "authority_id": out["authority_id"], "label": label}), 0o644)
        return {"node": out["node"], "authority_id": out["authority_id"]}

    def run(self, interval_s: float = 15.0, once: bool = False, beats: Optional[int] = None) -> Dict:
        """Report descriptors (only when changed - the controller decides), open a session, beat."""
        st = self.state()
        sent = 0
        with _client(st["url"], self._path("ca.pem"), self.token()) as c:
            _check(c.put("/v1/nodes/self/resources", json={"descriptors": self.resources()}))
            session = _check(c.post("/v1/nodes/self/session", json={"interval_s": interval_s}))["session"]
            seq = 0
            while True:
                seq += 1
                _check(c.post("/v1/nodes/self/heartbeat", json={"session": session, "seq": seq,
                                                                "values": host_facts()}))
                sent += 1
                if once or (beats is not None and sent >= beats):
                    return {"node": st["node"], "heartbeats": sent}
                time.sleep(interval_s)

    def rotate(self) -> Dict:
        """Two phases: the new token persisted (token.new) before it is confirmed; then it replaces
        the old one. A crash in between: rerun - a pending token is confirmed, or rotated again."""
        st = self.state()
        pending = self._path("token.new")
        if not os.path.exists(pending):
            with _client(st["url"], self._path("ca.pem"), self.token()) as c:
                out = _check(c.post("/v1/nodes/self/rotate"))
            _write(pending, out["token"])
        with open(pending) as f:
            new = f.read().strip()
        with _client(st["url"], self._path("ca.pem"), new) as c:
            confirmed = _check(c.post("/v1/nodes/self/rotate/confirm"))
        os.replace(pending, self._path("token"))
        return confirmed
