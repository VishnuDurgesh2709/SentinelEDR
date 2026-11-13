# Testing

Run from the repository root:

```sh
cd agent && go test ./... && go vet ./...
GOOS=linux GOARCH=arm64 go build -o /tmp/sentinel-agent-arm64 ./cmd/sentinel-agent
cd ../backend && ../.venv/bin/python -m pytest -q
cd ../dashboard && npm ci && npm run build
```

Create the Python environment with `python3 -m venv .venv` and
`.venv/bin/pip install -r backend/requirements-dev.txt` before running pytest.
Backend tests migrate a temporary SQLite database, install YAML rules, and
exercise enrollment, token authorization, event validation, idempotent
ingestion, detection, rule updates, audit records, and process ancestry.

These tests do not establish Linux kernel collector behavior, Docker Compose
deployment success, or resource usage. On this Apple Silicon Mac, a separate
PostgreSQL 16 ARM64 container was used to verify migration, YAML rule loading,
enrollment, idempotent ingestion, detection, alert query, and readiness via
FastAPI's TestClient. That check did not use the real agent or HTTPS proxy.

For a safe Ubuntu runtime demonstration, enroll and start the agent, then run
`sh tests/simulations/harmless_tmp_exec.sh`. The script copies `/bin/sleep`
to a temporary path, runs it for two seconds, and removes it. Query
`/api/v1/alerts` with the analyst token; an EDR-001 alert is expected if the
process connector and `/proc` enrichment captured the executable path. Never
modify sensitive system files for a demonstration.
