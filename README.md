<img src="docs/images/grundwerk.svg" alt="grundwerk" width="56">

# grundwerk.

## Lightweight Distributed Resource Management

**Resources. Identities. Access.**

Grundwerk is a lightweight Python toolkit for managing distributed computational infrastructure, identities and resource access.

It provides a consistent interface to hardware, processes, containers, databases and services across independent infrastructure nodes.

Grundwerk is built for the processes [Gleitzeit](https://pypi.org/project/gleitzeit/) runs: it provides the identities, access decisions and infrastructure resources behind Gleitzeit's workflows. It can also be used on its own.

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

- Lightweight and independently usable.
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

### Ecosystem integration

Grundwerk provides the infrastructure foundation for the Gleitzeit ecosystem.

- **Grundwerk** — infrastructure and resource management.
- **Gleitzeit** — auditable workflow execution.
- **Planspiel** — reproducible world simulation.
- **Weitblick** — predictive runtime oversight (planned).

Grundwerk operates independently of these applications and does not require a workflow engine.
