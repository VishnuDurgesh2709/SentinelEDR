# Implemented API routes

All `/api/v1` routes require a bearer token. Enrollment uses
`ENROLLMENT_TOKEN`; ingestion and heartbeat use a per-agent token; query and
rule routes use `ANALYST_TOKEN`. The latter is a temporary local development
credential pending individual accounts and RBAC.

| Method | Path | Access | Status |
|---|---|---|---|
| POST | `/api/v1/agents/register` | Enrollment | Implemented |
| POST | `/api/v1/agents/heartbeat` | Agent | Implemented |
| POST | `/api/v1/events/batch` | Agent | Process events only |
| GET | `/api/v1/agents`, `/api/v1/agents/{agent_id}` | Analyst | Implemented |
| GET | `/api/v1/events`, `/api/v1/events/{event_id}` | Analyst | Process events only |
| GET | `/api/v1/processes/{process_id}/tree` | Analyst | Ancestry by event ID |
| GET | `/api/v1/alerts`, `/api/v1/alerts/{alert_id}` | Analyst | Implemented |
| GET | `/api/v1/alerts/statistics` | Analyst | Implemented |
| PATCH | `/api/v1/alerts/{alert_id}` | Analyst | Status and notes |
| GET, POST | `/api/v1/rules` | Analyst | Implemented for process path rules |
| PATCH | `/api/v1/rules/{rule_id}` | Analyst | Enabled flag only |
| GET | `/health`, `/ready` | Local | Implemented |

The API rejects extra event fields and events whose endpoint ID differs from
the authenticated agent. Batch size is 1–1000. A successful repeated event
ID is counted as a duplicate. Response action routes are absent.
