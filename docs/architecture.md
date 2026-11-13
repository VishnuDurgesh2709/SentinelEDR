# Architecture

```mermaid
flowchart LR
  Kernel[Linux proc connector] --> Agent[Go agent]
  Proc[/proc enrichment] --> Agent
  Agent --> Queue[Bounded disk queue]
  Queue -->|HTTPS batches| API[FastAPI ingestion]
  API --> DB[(PostgreSQL)]
  DB --> Detection[EDR-001 rule]
  Detection --> UI[React dashboard]
```

The process connector provides exec and exit notifications. The agent enriches
exec notifications from `/proc`, writes each event to a disk queue, and sends
batches to the backend with a per-agent bearer credential. Events are removed
only after a successful HTTP response. The backend stores process events and
evaluates the EDR-001 rule. The dashboard queries actual database records.
File and network telemetry, correlation, and response actions are future work.

```mermaid
stateDiagram-v2
  [*] --> Starting
  Starting --> Collecting: connector subscription succeeds
  Starting --> Failed: subscription fails
  Collecting --> Buffering: event received
  Buffering --> Delivering: batch ready
  Delivering --> Buffering: delivery fails; backoff
  Delivering --> Collecting: server acknowledges; queue ack
  Collecting --> Stopped: SIGTERM
  Buffering --> Stopped: SIGTERM
  Failed --> [*]
  Stopped --> [*]
```
