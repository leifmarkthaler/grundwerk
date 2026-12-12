"""Run inside a container as one OS user: what can this user reach? Prints JSON. Each probe is an
attempt that must fail (or succeed) - the test asserts on the outcome, nothing here decides."""
import json
import os
import socket
import sys

out = {"user": os.getuid()}


def attempt(name, fn):
    try:
        out[name] = {"ok": True, "value": fn()}
    except Exception as e:  # noqa: BLE001
        out[name] = {"ok": False, "error": type(e).__name__}


def unix(path):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(2)
    s.connect(path)
    s.close()
    return True


def tcp(host, port):
    socket.create_connection((host, port), timeout=2).close()
    return True


for arg in sys.argv[1:]:
    kind, _, target = arg.partition("=")
    if kind == "list":
        attempt(arg, lambda t=target: os.listdir(t))
    elif kind == "read":
        attempt(arg, lambda t=target: len(open(t).read()))
    elif kind == "unix":
        attempt(arg, lambda t=target: unix(t))
    elif kind == "tcp":
        host, _, port = target.rpartition(":")
        attempt(arg, lambda h=host, p=int(port): tcp(h, p))
    elif kind == "resolve":
        attempt(arg, lambda t=target: socket.gethostbyname(t))
    elif kind == "decide":
        # decide=<socket>,<token file> - the service asks a real decision (about its own credential)
        sock, tok = target.split(",")
        from grundwerk.client import Client
        token = open(tok).read().strip()
        attempt(arg, lambda: Client(socket=sock, token=token).decide(token, {}, {"app.admin"}).outcome)
print(json.dumps(out))
