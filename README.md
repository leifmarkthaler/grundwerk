<img src="https://raw.githubusercontent.com/leifmarkthaler/grundwerk/v0.1.0/docs/images/grundwerk.svg" alt="grundwerk" width="56">

# grundwerk.

## Lightweight Distributed Resource Management for Gleitzeit

**Resources. Identities. Access.**

Grundwerk provides the infrastructure foundation for [Gleitzeit](https://pypi.org/project/gleitzeit/)'s distributed execution architecture.

It manages identities, access rights, hardware resources and services across independent infrastructure nodes, enabling Gleitzeit to execute workflows within explicitly authorized and controlled environments.

Grundwerk operates independently of Gleitzeit at runtime, but its scope and development are driven by the requirements of the Gleitzeit ecosystem.

Status: **0.1.0 (alpha)** — the identity authority and the node registry. Interfaces may still change.

### In 0.1

- **Identity and authorization**: principals, credentials, groups and scoped grants; decisions with
  evidence; Grundwerk's infrastructure roles and per-application policies (`gleitzeit.*`) in one engine.
- **Operation-bound decisions** (0.1.5): a decision can echo a caller's context and nonce under its
  hash (v4), so an application binds it to exactly one operation and verifies that offline.
- **Its own Redis** — never shared with Gleitzeit — run privately by Grundwerk; backups, verified
  archives, atomic restore and credential-rotating recovery; schema migrations.
- **A local HTTP API** on a unix socket and a Python client (sync and async).
- **Nodes**: enrollment over TLS from a local CA, typed resource descriptors, heartbeats in host or
  container scope, permission-filtered discovery; the node agent.
- Linux (x86-64, ARM64) and macOS on Apple Silicon; Python 3.11+.

Execution environments and resource admission are not part of 0.1.x. The scope below is the whole
project, not this release.

### Install

```
pip install "grundwerk[server]"          # the service; add [node] on machines running the node agent
grundwerk --data-dir ~/.grundwerk init    # needs redis-server on the PATH
grundwerk --data-dir ~/.grundwerk serve
```

Documentation: [identity and the service](https://github.com/leifmarkthaler/grundwerk/blob/v0.1.5/docs/identity.md) · [nodes](https://github.com/leifmarkthaler/grundwerk/blob/v0.1.5/docs/nodes.md) ·
[the decision hash](https://github.com/leifmarkthaler/grundwerk/blob/v0.1.5/docs/decision-hash.md) ·
[identifiers and names](https://github.com/leifmarkthaler/grundwerk/blob/v0.1.5/docs/identifiers.md) ·
[changelog](https://github.com/leifmarkthaler/grundwerk/blob/v0.1.5/CHANGELOG.md)

### Scope

- Identity, group and credential management.
- Scoped roles, grants and access control.
- Distributed node registration and resource discovery.
- Host, process, CPU, memory and GPU monitoring.
- Service registration and lifecycle management.
- Container management and resource enforcement.
- Workload-level resource accounting.
- Delegated infrastructure administration.
- Auditable authorization decisions.

### Design principles

- Lightweight and independently operable.
- Local-first, distributed by design.
- Minimal dependencies.
- Optional network services.
- No mandatory external infrastructure.
- Explicit trust boundaries and scoped permissions.
- Local enforcement of resource access.
- Reuse of established operating-system and container mechanisms.

### Architecture

A Grundwerk instance can operate as an identity authority, a resource node, an administrative controller, or a combination of these.

Multiple instances can cooperate across machines while retaining control over their local resources.

Applications interact with registered identities, resources and services through consistent discovery and authorization interfaces.

### Non-goals

Grundwerk is intentionally not:

- A workflow orchestration or task scheduling engine.
- A container orchestration platform or Kubernetes replacement.
- A distributed consensus system or general-purpose service mesh.
- A general-purpose remote shell or infrastructure provisioning system.
- A replacement for operating-system security, container isolation or database-native access controls.
- A comprehensive infrastructure observability platform.

Grundwerk is not intended to become a general-purpose infrastructure management platform. Its development is guided by the requirements of Gleitzeit and its ecosystem.

### Ecosystem integration

Grundwerk provides the infrastructure foundation for the Gleitzeit ecosystem.

- **Grundwerk** — infrastructure and resource management.
- **Gleitzeit** — auditable workflow execution.
- **Planspiel** — reproducible world simulation.
- **Weitblick** — predictive runtime oversight (planned).

Grundwerk operates independently of these applications and does not require a workflow engine.

### License

MIT (see [LICENSE](LICENSE)) from 0.1.3; releases up to and including 0.1.2 were published under
Apache-2.0 and keep that license. Third-party code keeps its own license: the test-only copy of
`canonicalize` (Samuel Erdtman) in `tests/js/canonicalize/` is Apache-2.0, with its license text and
attribution there.
