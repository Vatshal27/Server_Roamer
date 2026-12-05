# Firewall and port enforcement design status

ServerRoamer's intended product direction is a host protection layer for all configured services on a server, first locally and later in network/multi-host deployments. Port inventory is one input; web access and authentication signals help detect abuse. Enforcement must be scoped, reversible, observable, and recoverable. No universal guarantee is realistic, but the objective is to reduce exposure and mitigate supported attacks without causing an administrator lockout or disrupting legitimate websites.

Current code inventories TCP listeners and bound UDP sockets across IPv4/IPv6 procfs tables and best-effort maps socket inodes to process ID/name. These features are observability. A separate auth-source adapter is present but not enabled, not host-kernel-validated here, and not reachable from the unprivileged monitor service.

Use `serverroamer --config /path/to/config.json --list-ports` for a read-only snapshot. It returns a completeness flag, socket records, collection errors, and `firewall_changes: 0`. The output describes the current network namespace's bound sockets, not a complete public attack surface: cloud security groups, NAT, containers/other namespaces, routing and upstream ACLs are separate layers.

The user requested default-deny inbound with an explicit allowlist and local journal/CLI notifications, targeting Ubuntu/Debian nftables. Required allowed ports/protocols are not yet supplied; do not activate a default-deny ruleset until SSH administration and other required services are listed and there is a tested out-of-band recovery path.

The requested "keep everything accessible" is not compatible with default-deny. Listing listening ports helps review exposure but does not tell whether each listener should be public or private; a socket bound to 127.0.0.1 is local-only, while a wildcard address may be reachable subject to routing and upstream firewalls. Use inventory/alerts to learn the current state first; choose exposure policy per service before any block action.

Implemented dry-run `--plan-response`: high-severity auth bursts and configured web request bursts meeting a separate threshold yield proposals only. No nftables command runs. The default firewall remains disabled.

The checkout has a one-shot `--apply-response` path with explicit config/environment gates and strict auth-evidence checks. The generated table/timed-set behavior passed an isolated user/network-namespace smoke test, but host kernel access is unavailable and first-time table setup refuses to proceed without a separately reviewed persistent watchdog. The live systemd monitor has no network-admin capability. No host rules have been applied; the CLI stays fail-closed until a staging VM validates actual deployment, service privileges and rollback.

No firewall commands have been executed against the host and no system firewall configuration has been changed. The isolated user/network-namespace test can be run via `.venv/bin/python -m serverroamer.blocking_lab`; it creates/removes its own uniquely marked lab table only inside the disposable namespace.
