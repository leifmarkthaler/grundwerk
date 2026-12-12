# Nodes - enrolled machines, their resources, discovery

A **node** is a machine running the Grundwerk node agent, enrolled at a controller (a Grundwerk
service). It is a principal of kind `node` in the controller's authority - not a Gleitzeit worker
(an execution process, which may run on a node), not a service principal (a program's identity), and
it does not run anything for anyone in this version: it **describes** what it has, and is
**discovered**. Resource allocation and remote lifecycle management are later work.

**Identity is credential-based, not hardware-attested.** Whoever holds a node's credential (the
agent's `token` file) is that node to the controller. Protect it like a key; revoke it if a machine
is lost.

## Controller

```
grundwerk --data-dir DIR serve --listen 0.0.0.0:8443 --tls-hostname ctl.hospital.local
```

- A dedicated local CA (`DIR/tls/ca.key`, 0600, ten years) signs the controller's server certificate
  (`server.pem`, 397 days, for the `--tls-hostname` names). It is issued at start when missing, within
  30 days of expiry, or for other names - **renewal** is a new certificate from the same CA, so
  enrolled nodes keep working. A new CA means every node must get the new `ca.pem` (re-enrollment).
- The TCP listener offers only health, enrollment and a node's own endpoints (no administration, no
  discovery, no decisions), with a request-size limit (64 KiB) and an enrollment-attempt limit; the
  rest of the API stays on the local socket.

## Enrolling a node

```
grundwerk --data-dir DIR node-enrollment --url https://ctl.hospital.local:8443 --label h200 --out h200.bundle
# carry the bundle to the machine; on it:
grundwerk node enroll --bundle h200.bundle --data-dir /var/lib/grundwerk-node --label h200 --resources res.json
grundwerk node run --data-dir /var/lib/grundwerk-node          # --interval 15 (seconds); --once: one heartbeat
```

- An **enrollment code** (in the 0600 bundle, with the controller's URL and CA) is single-use and
  short-lived (15 minutes by default, at most 24 hours) - created by a holder of
  `grundwerk.node.enroll`. Unknown, expired, used or invalidated codes are refused alike.
- Consuming it, in one transaction, creates the node principal, its registry record, its grant
  (`grundwerk.node` on its own scope - nothing else) and its credential. If the answer is lost after
  that commit, an administrator re-enrolls the node (`--reenroll NODE`): same id, old credentials
  revoked, descriptors kept.
- The node trusts exactly the CA from the bundle, with hostname verification - never plain HTTP,
  never the first certificate it sees.

## What a node reports

- **Descriptors** - the local allowlist `resources.json`, sent only when it changed: typed `gpu`,
  `service`, `database`, `storage`, `host` entries; unknown fields, URLs and `@` refused - no
  connection strings, no secrets (they stay on the node). A node writes only its own.
- **Heartbeats** in a session: a rising sequence, at most one per second, basic host facts (load,
  free memory and disk, uptime - standard library only). Ephemeral: their own Redis key space with
  expiry, outside the authorization revision and the backups. Freshness comes from the controller's
  receipt time: `fresh`, `stale` (no heartbeat for 3 intervals), `unknown` (none) - never "healthy"
  from silence; a node that is not active shows its status instead (`disabled`, `revoked`, `retired`).

### Observation scope

Every heartbeat says what its values describe:

- **`host`**: the agent runs natively and reports the machine: memory, CPUs, load and uptime. It uses
  psutil when installed (`pip install "grundwerk[node]"`, on Linux and macOS alike), otherwise what
  `/proc` tells on Linux. **This is the recommended way to run a node agent**, even when Gleitzeit and
  the Grundwerk server run in containers.
- **`container`**: the agent runs in a container (detected by the runtime's markers) and reports only
  its own environment: memory limit and usage and its CPU quota from its cgroup. It does not report the
  host's load or memory, which describe the machine and not the container. A container never gets
  host privileges just to observe more.

## States and credentials

`active`, `disabled` (refused, reversible), `revoked` (every credential, pending ones too), `retired`
(final; never re-enrolled, the id never reused) - `grundwerk.node.manage`. Rotation
(`grundwerk node rotate`) has two phases: a new credential (persisted by the agent before it is
confirmed), then confirmation with it, which revokes the old ones; at most one rotation pending, a
lost answer recovered by rotating again, confirmation idempotent.

## Discovery

`GET /v1/nodes`, `/v1/nodes/{id}`, `/v1/resources?kind=` (local API; `grundwerk.discover` on the
installation, a node, or one resource). What may not be discovered is absent - the same 404 as for
what does not exist. A grant on one resource shows that resource and nothing of its siblings.
Discovery is advisory: it reserves nothing.

## Backup and recovery

Nodes, descriptors and codes are in the archive; heartbeats are not. Recovery revokes every
credential - nodes included - invalidates every unconsumed enrollment code and returns an inventory
of the nodes eligible for re-enrollment; replacement codes are issued only when an administrator
asks for them. Retired nodes stay retired.
