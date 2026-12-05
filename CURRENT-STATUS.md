# ServerRoamer Current Status

Checked: 2026-12-06

## Current state

Current build provides an alert-only observer and dry-run response proposals. It can apply a temporary nftables source block only via the explicitly invoked `--apply-response` one-shot path when approved config/env gates, root access, a readback-verified persistent rollback watchdog, clean collection, management allowlist, and recovery confirmation are all present. It does not automatically block from monitor mode, filter HTTP inline, install patches, or guarantee protection.

The current Docker lab passes: an end-to-end synthetic auth-burst scenario in an isolated container using the production nftables adapter; the source was blocked, recovered, and a separate timed source block expired. The adapter rollback marker remained armed through apply and recovery. Full suite: 289 tests passed (1 skipped); Ruff and mypy passed. This proves only the tested auth-burst path in a disposable container; it does not prove watchdog behavior across real service stop/reboot or live-host protection.

Live host readback: `serverroamer.service` is active as unprivileged `serverroamer` and has no `CAP_NET_ADMIN`. The current shell cannot read `/etc/serverroamer` (root-owned directory, mode 0750) or `/var/lib/serverroamer` (service-owned, mode 0700); the service's `ConditionPathExists` passed, so config presence must be checked as root rather than reported missing. `/opt/serverroamer` exists, but its installed rollback helper is absent, the system rollback unit is not installed, and this session has no non-interactive sudo. No production firewall rules were changed; blocking is not active or verified. An unrelated `book-tool-db-1` container was left running.

## Remaining work, in order

1. Rerun the full ServerRoamer suite after today's lab/harness changes.
2. Validate the production adapter and persistent rollback watchdog together in a disposable VM: nft syntax and ownership, timed expiry, restart/boot behavior, allowlist protection, failure recovery, and lockout rollback. The Docker lab mocks the watchdog and does not establish its behavior.
3. For one-shot tests only, run `serverroamer --config ... --apply-response` with a reviewed management CIDR, verified out-of-band recovery, root, and explicit approval flags. This CLI path performs a fresh, non-persisting collection cycle and submits only correlated high-severity auth-burst sources to the guarded adapter. It is not automatic in `--monitor` mode. HTTP burst candidates remain dry-run only.
4. Measure detection precision/recall, false positives, latency, and collection gaps against reviewed replay fixtures; tune thresholds and clearly list unsupported signals.
5. Add and validate an HTTP proxy/WAF integration for request-level protection; host source-IP firewall rules do not inspect HTTP content. Add provider/CDN mitigation for volumetric DDoS.
6. Validate target-distribution installation, ACL/log rotation, systemd behavior, update/rollback and recovery in staging. Configure independent alerts and remote immutable audit only after provider-side retention and exact-version receipts are verified.
7. Treat multi-host control plane, policy delivery and fleet isolation as later work. No universal attack-prevention or availability guarantee is possible.

For detailed technical designs and gates, see `PROTECTION-ROADMAP.md`, `FIREWALL-ROADMAP.md`, `PRODUCTION-REMAINING.md`, `ARCHITECTURE.md`, and deployment guides. These are implementation guides, not additional current-status sources.
