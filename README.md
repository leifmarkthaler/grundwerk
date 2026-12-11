<img src="docs/images/grundwerk.svg" alt="grundwerk" width="56">

# grundwerk.

## Lightweight Infrastructure Utilities

**Observe. Isolate. Enforce.**

Grundwerk is a lightweight Python toolkit for observing and managing computational execution environments.

It provides a consistent interface to existing system monitoring, container management and resource enforcement mechanisms.

Status: **planning** - nothing usable yet.

### Scope

- Host and process monitoring.
- CPU, memory and GPU telemetry.
- Docker container lifecycle management.
- Workload-level resource accounting.
- Execution limits and timeouts.
- Infrastructure event reporting.
- Controlled workload termination.

### Design principles

- Lightweight and independently usable.
- Local-first operation.
- Minimal dependencies.
- No mandatory external services.
- Reuse established infrastructure mechanisms.
- Explicit resource constraints.
- Optional integration with Gleitzeit and Weitblick.

### Non-goals

Grundwerk provides lightweight, distributed resource and identity management. It is intentionally not:

- A workflow orchestration or task scheduling engine.
- A container orchestration platform or Kubernetes replacement.
- A distributed consensus system or general-purpose service mesh.
- A general-purpose remote shell or infrastructure provisioning system.
- A replacement for operating-system security, container isolation or database-native access controls.
- A comprehensive infrastructure observability platform.

Grundwerk integrates with existing infrastructure and exposes its resources, identities and services through a consistent management and authorization interface. It operates independently of Gleitzeit and does not require a workflow engine.

### Ecosystem integration

Grundwerk complements the Gleitzeit ecosystem by providing infrastructure observations and execution controls when required.

It is an optional supporting utility, not a foundational dependency of the architecture.
