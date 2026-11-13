# SentinelEDR

SentinelEDR is an in-progress Linux endpoint detection and response system.
It currently implements a real event-driven Go process agent, authorized
enrollment, PostgreSQL process event ingestion, and an initial detection rule.
It is **not yet a complete EDR**. No performance or production-readiness claim
is made.

## Current architecture

See [architecture](docs/architecture.md) and [agent design](docs/agent-design.md).
The Linux kernel process connector supplies exec and exit notifications; `/proc`
enriches them, a bounded disk queue persists them, and an HTTPS client submits
batches to the FastAPI ingestion API. PostgreSQL stores events and initial alerts.

## Requirements

- Ubuntu 24.04 ARM64 or AMD64, with connector and proc events enabled
- Go 1.24 or newer to build the agent
- A dedicated `sentineledr` system account and privileges described in
  [agent design](docs/agent-design.md)
- Docker Compose for the local backend deployment

## Build and test

```sh
cd agent
go test ./...
GOOS=linux GOARCH=arm64 go build -o sentinel-agent ./cmd/sentinel-agent
```

The binary cannot run on macOS. Linux collector tests can run on Ubuntu with
`go test ./...`. Cross building verifies compilation, not kernel access.

## Backend and dashboard setup on the Ubuntu VM

Copy `.env.example` to `.env` and replace every placeholder with independent
random secrets. Use hex strings for the database password to avoid URL
encoding issues. Run `sh deploy/scripts/dev-certificate.sh`, then
`docker compose up --build -d`. The API is available only on
`https://localhost:8443`; the dashboard is served at the same address. The
generated certificate is for local development.
Inspect `docker compose logs backend` and `curl --cacert
deploy/docker/tls/server.crt https://localhost:8443/ready`. Docker Compose
also applies the Alembic migration. Stop with `docker compose down`.

Enroll an agent using the `ENROLLMENT_TOKEN` from your local `.env`:

```sh
curl --cacert deploy/docker/tls/server.crt \
  -H "Authorization: Bearer YOUR_ENROLLMENT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"ubuntu-vm","operating_system":"Ubuntu 24.04","architecture":"arm64","agent_version":"0.1"}' \
  https://localhost:8443/api/v1/agents/register
```

Save the returned endpoint ID and agent token securely.

## Ubuntu agent setup

The following commands assume you have already enrolled an endpoint.

```sh
sudo useradd --system --home /var/lib/sentineledr --shell /usr/sbin/nologin sentineledr
sudo install -d -m 0700 -o sentineledr -g sentineledr /var/lib/sentineledr/queue
sudo install -d -m 0750 -g sentineledr /etc/sentineledr
sudo install -m 0755 agent/sentinel-agent /usr/local/bin/sentinel-agent
sudo install -m 0640 -g sentineledr agent/config.example.json /etc/sentineledr/agent.json
sudo install -m 0644 deploy/docker/tls/server.crt /etc/sentineledr/server.crt
sudo install -m 0644 deploy/systemd/sentineledr-agent.service /etc/systemd/system/
```

Edit `agent.json` with the enrolled endpoint ID and trusted HTTPS backend
address. Place the token in `/etc/sentineledr/agent.token` with owner
`sentineledr`, mode `0600` (for example, using `sudo install -m 0600
-o sentineledr -g sentineledr /path/to/token /etc/sentineledr/agent.token`).
Do not commit tokens. Then run:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now sentineledr-agent
journalctl -u sentineledr-agent -f
```

The agent emits JSON health logs once a minute. Until the backend is reachable,
queued events remain on disk up to the configured limit.

## Project status

| Milestone | Status |
|---|---|
| 1. Foundation and process agent | Implemented; Ubuntu runtime verification pending |
| 2. Backend and PostgreSQL | Partial: enrollment, process ingestion, migrations, and ARM64 PostgreSQL smoke check passed; Ubuntu Compose verification pending |
| 3. Detection and correlation | Partial: YAML loaded EDR-001 rule implemented; correlation pending |
| 4. Dashboard | Partial: overview, endpoints, alerts, events, rules, alert notes and status use real API data; process explorer incomplete |
| 5. File and network telemetry | Pending |
| 6. Response and hardening | Pending |
| 7. Full verification and benchmarks | Pending |

Screenshots: pending visual verification. Performance measurements:
pending Ubuntu test workload. Known limitations are in
[agent design](docs/agent-design.md), [security model](docs/security-model.md),
and [limitations](docs/limitations.md). See [testing](docs/testing.md) and the
[API reference](docs/api-reference.md) for verification and route details.
