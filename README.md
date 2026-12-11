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

Grundwerk is not a distributed orchestration engine, container runtime, monitoring platform, cluster manager or autonomous supervisory system.

It does not replace Docker, Kubernetes, Prometheus or existing operating-system security mechanisms.

### Ecosystem integration

Grundwerk complements the DOS Agents ecosystem by providing infrastructure observations and execution controls when required.

It is an optional supporting utility, not a foundational dependency of the architecture.
