# Security model and current gaps

Agent enrollment requires a configured provisioning token. The backend creates
a random per-agent bearer token and stores only its SHA-256 hash. The agent
loads the token from a permission-restricted file. The local deployment proxy
terminates TLS, and the agent validates its certificate using a configured
trust file. The proxy binds to loopback only. Event ingestion checks that the
credential's endpoint ID matches every event in a batch. Rule and alert writes
record audit rows.

The current analyst interface uses one environment-provided token. It lacks
individual accounts, roles, session management, and credential rotation. It
must not be exposed to untrusted networks. The response API is intentionally
absent until authentication, authorization, and endpoint process identity
checks are implemented. Local development certificates are self-signed and
short-lived; production deployment requires a managed CA and proper secret
storage. No vulnerability scan has been performed.
