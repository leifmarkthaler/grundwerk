<img src="docs/images/grundwerk.svg" alt="grundwerk" width="56">

# grundwerk.

## Lightweight Distributed Resource Management for Gleitzeit

**Resources. Identities. Access.**

Grundwerk provides the infrastructure foundation for [Gleitzeit](https://pypi.org/project/gleitzeit/)'s distributed execution architecture.

It manages identities, access rights, hardware resources and services across independent infrastructure nodes, enabling Gleitzeit to execute workflows within explicitly authorized and controlled environments.

Grundwerk operates independently of Gleitzeit at runtime, but its scope and development are driven by the requirements of the Gleitzeit ecosystem.

Status: **planning** — not yet ready for use.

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
