"""Isolation in both directions (A7, decision 0006) - in Docker, only with GRUNDWERK_ISOLATION=1 (it
builds an image, which needs the network; the regular suite stays offline).

- native profile: one Linux container, Grundwerk and Gleitzeit as separate OS users;
- containerized profile: docker/compose.isolation.yml - Grundwerk without any network, Gleitzeit's
  Redis on Gleitzeit's private network, only the API socket shared.
Every probe that must fail is an attempt that fails; the API calls that must work, work."""
import json
import os
import shutil
import subprocess
import time
import uuid

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMAGE = "grundwerk-isolation:test"
pytestmark = pytest.mark.skipif(os.environ.get("GRUNDWERK_ISOLATION") != "1" or not shutil.which("docker"),
                                reason="isolation tests: GRUNDWERK_ISOLATION=1 and Docker")


def sh(*args, check=True, timeout=600):
    return subprocess.run(args, capture_output=True, text=True, check=check, timeout=timeout)


@pytest.fixture(scope="module")
def image():
    sh("docker", "build", "-q", "-f", os.path.join(ROOT, "docker", "Dockerfile"), "-t", IMAGE, ROOT, timeout=900)
    return IMAGE


def probes(line: str) -> dict:
    return json.loads(line.split(" ", 1)[1])


def denied(result: dict, name: str) -> bool:
    return not result[name]["ok"]


def test_native_profile_separate_os_users(image):
    out = sh("docker", "run", "--rm", "--label", "grundwerk.test=1", image, "sh", "/opt/native_profile.sh").stdout
    lines = {l.split(" ", 1)[0]: probes(l) for l in out.splitlines() if l.startswith(("GLEITZEIT ", "GRUNDWERK "))}
    gz, gw = lines["GLEITZEIT"], lines["GRUNDWERK"]
    D = "/var/lib/grundwerk/data"
    # Gleitzeit's user: nothing of Grundwerk's database ...
    assert denied(gz, f"list={D}") and denied(gz, f"read={D}/redis.password") and denied(gz, f"unix={D}/redis.sock")
    assert denied(gz, "tcp=127.0.0.1:6379")                              # Grundwerk's Redis has no TCP port
    # ... but the API, and its own Redis
    assert gz["unix=/run/grundwerk/api.sock"]["ok"]
    assert gz["decide=/run/grundwerk/api.sock,/home/gleitzeit/token"]["value"] in ("denied", "allowed")
    assert gz["unix=/var/lib/gleitzeit/redis.sock"]["ok"]
    # Grundwerk's user: nothing of Gleitzeit's
    assert denied(gw, "list=/var/lib/gleitzeit") and denied(gw, "read=/home/gleitzeit/token")
    assert denied(gw, "unix=/var/lib/gleitzeit/redis.sock")


@pytest.fixture
def compose(image):
    project = f"grundwerk-iso-{uuid.uuid4().hex[:6]}"
    base = ["docker", "compose", "-p", project, "-f", os.path.join(ROOT, "docker", "compose.isolation.yml")]
    sh(*base, "up", "-d")
    try:
        yield base
    finally:
        sh(*base, "down", "-v", check=False)


def exec_(base, service, *args, user=None):
    cmd = [*base, "exec", "-T"] + (["-u", user] if user else []) + [service, *args]
    return sh(*cmd, check=False)


def test_containerized_profile_both_directions(compose):
    base = compose
    for _ in range(150):
        if exec_(base, "gleitzeit", "test", "-S", "/run/grundwerk/api.sock").returncode == 0:
            break
        time.sleep(0.2)
    else:
        pytest.fail("Grundwerk did not start: " + sh(*base, "logs", "grundwerk", check=False).stdout[-2000:])
    # the provisioner's step: the service token handed to Gleitzeit (here through the harness)
    token = exec_(base, "grundwerk", "python3", "-c", "from grundwerk.provision import consume; "
                  "print(consume('/var/lib/grundwerk/handover.json')['service']['token'])", user="0").stdout.strip()
    assert token.startswith("gw.")
    exec_(base, "gleitzeit", "sh", "-c", f"umask 077; printf %s '{token}' > /home/gleitzeit/token", user="1002")

    def probe(service, *checks):
        return json.loads(exec_(base, service, "python3", "/opt/isolation_check.py", *checks).stdout)

    gz = probe("gleitzeit", "resolve=grundwerk", "list=/var/lib/grundwerk", "tcp=gleitzeit-redis:6379",
               "decide=/run/grundwerk/api.sock,/home/gleitzeit/token")
    assert denied(gz, "resolve=grundwerk")                               # no network path to Grundwerk at all
    assert denied(gz, "list=/var/lib/grundwerk")                         # its volume is not mounted here
    assert gz["tcp=gleitzeit-redis:6379"]["ok"]                          # Gleitzeit's own Redis
    assert gz["decide=/run/grundwerk/api.sock,/home/gleitzeit/token"]["ok"]
    gw = probe("grundwerk", "resolve=gleitzeit-redis", "tcp=gleitzeit-redis:6379", "list=/home/gleitzeit")
    assert denied(gw, "resolve=gleitzeit-redis") and denied(gw, "tcp=gleitzeit-redis:6379")
    # Gleitzeit's Redis stopped: authorization goes on
    sh(*base, "stop", "gleitzeit-redis")
    gz = probe("gleitzeit", "decide=/run/grundwerk/api.sock,/home/gleitzeit/token")
    assert gz["decide=/run/grundwerk/api.sock,/home/gleitzeit/token"]["ok"]
    # Grundwerk stopped: Gleitzeit's decision fails closed - no fallback to any database
    sh(*base, "stop", "grundwerk")
    gz = probe("gleitzeit", "decide=/run/grundwerk/api.sock,/home/gleitzeit/token")
    assert not gz["decide=/run/grundwerk/api.sock,/home/gleitzeit/token"]["ok"]
    assert gz["decide=/run/grundwerk/api.sock,/home/gleitzeit/token"]["error"] == "Unavailable"
