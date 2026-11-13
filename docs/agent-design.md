# Agent design and limitations

The native Linux process connector (`NETLINK_CONNECTOR`, `CN_IDX_PROC`) emits
exec and exit notifications. It requires kernel `CONFIG_CONNECTOR` and
`CONFIG_PROC_EVENTS`, plus permission to subscribe. On Ubuntu, verify support
with `zgrep -E 'CONFIG_(CONNECTOR|PROC_EVENTS)=' /proc/config.gz` or the kernel
config under `/boot`. The service grants `CAP_NET_ADMIN` for subscription and
`CAP_DAC_READ_SEARCH` for `/proc` enrichment; reduce capabilities if your
enabled collector and host policy permit. The service runs as a dedicated
account, not root.

The collector is event driven, but it is not lossless. The kernel may drop
netlink messages under pressure; `ENOBUFS` is logged. If a process exits
before enrichment, executable, command line, UID, and start ticks remain
absent. The agent caches start ticks from observed exec events to identify
subsequent exits, but an exit without a seen exec has no stable identity.
`process_start_ticks` is relative to boot and must be paired with `boot_id`
and endpoint ID. Parent start ticks are collected when available. PID alone
is never a stable process identity. The identity cache is capped at 100,000
entries and logs when reset; exits after a reset may lack start ticks.

Each event gets a random 128-bit ID and is atomically written to a 0700 disk
queue. The queue has a byte limit; full queue events are rejected, counted,
and logged with the reason. Queue files survive restart. HTTP delivery uses
TLS certificate validation from Go's default trust store. The server must
deduplicate event IDs because a crash after server acceptance but before
local acknowledgement can cause redelivery. Retries use capped exponential
backoff with jitter. The queue itself stores no sensitive file contents.

Current scope is process start and exit only. File, network, authentication,
and response collectors are later milestones. The connector's event payload
does not include complete process metadata, so an exec event for a very short
lived process may have only PID and timestamp.
