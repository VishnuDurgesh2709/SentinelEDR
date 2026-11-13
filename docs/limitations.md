# Known limitations

- Linux kernel process connector runtime has not been exercised in the target
  Ubuntu 24.04 ARM64 VM. Cross compilation proves build compatibility only.
- Connector notifications may be dropped under pressure; `ENOBUFS` is logged,
  but no kernel sequence gap metric is implemented.
- Short lived processes can exit before `/proc` enrichment. Such fields remain
  absent. Parent identity is incomplete when parent start ticks are missing.
- The queue has a disk bound and reports overflow, but the current design logs
  overflow rather than reserving a separate emergency channel for drop records.
- File, network, and authentication telemetry are not implemented.
- Only EDR-001 is implemented. Multi-event correlation and the nine other
  requested detections are not implemented.
- The dashboard has overview, endpoints, events, alerts, a basic alert detail
  panel, and rules. Full investigation, process explorer, response, and
  settings pages are not implemented.
- Analyst access uses a single environment-provided token; individual user
  accounts, roles, endpoint authorization, and credential rotation are absent.
- Process termination response is not implemented. There is no remote command
  execution capability.
- PostgreSQL migration and API ingestion passed against a temporary ARM64
  PostgreSQL container on macOS. Full Docker Compose deployment and native
  agent-to-backend delivery remain unverified; the Compose build was held up
  by slow base-image downloads, and no Ubuntu VM was present.
- No CPU, memory, ingestion latency, or dependency vulnerability measurements
  have been collected. No production readiness claim is made.
