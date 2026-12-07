# ServerRoamer Current Status

Checked: 2026-12-06

## Current state

The optional monitor-to-broker source response remains a draft; request/evidence checks do not authenticate local log data against a compromised service account. Host enforcement is not verified. HTTP bursts stay dry-run.

The Docker lab passes its isolated synthetic auth-burst detector/planner and broker-worker/production-adapter scenario; source blocking, recovery, and separate timed expiry are checked. It does not run the real socket-activated systemd broker, monitor loop, or watchdog. After the evidence-validation edits: 12 unit tests pass; Ruff and mypy pass. The Docker pass predates these latest edits and should be rerun. Restart/reboot recovery remains unproven.

The broker unit is installed and systemd reports the response socket active, but its pathname is absent and the broker service is inactive. The observer is running without `CAP_NET_ADMIN`; rollback guard is active/enabled. No production firewall changes were made.

## Remaining work, in order

1. Diagnose why the enabled socket has no pathname and broker unit remains inactive; validate the actual monitor/service interaction without host firewall mutation.
2. Fix the evidence-authenticity boundary and add replay/cooldown controls before live enforcement.
3. Test full broker/monitor/watchdog lifecycle in an isolated VM, including allowlist, TTL, audit, restart, rollback, reboot and unaffected legitimate traffic; rerun Docker plus full checks after changes.
4. Consider host rollout only after these checks, operator review of management CIDR and verified out-of-band recovery.
5. Measure detection precision/recall, false positives, latency, and collection gaps against reviewed replay fixtures; tune thresholds and list unsupported signals.
6. Add validated WAF/proxy protection and upstream provider mitigation as separate layers.
7. Treat fleet control and universal protection claims as out of scope.

For detailed technical designs and gates, see `PROTECTION-ROADMAP.md`, `FIREWALL-ROADMAP.md`, `PRODUCTION-REMAINING.md`, `ARCHITECTURE.md`, and deployment guides. These are implementation guides, not additional current-status sources.
