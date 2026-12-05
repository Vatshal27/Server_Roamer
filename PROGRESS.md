# ServerRoamer Progress

## Current progress — 2026-12-06

- Implemented a local-first, unprivileged observer for configured authentication/web logs, listeners, system signals, package updates, and local audit integrity. It emits alerts and dry-run response proposals.
- Added an explicit one-shot `--apply-response` path gated by config approval, per-invocation acknowledgment, root, clean evidence, management allowlist, recovery confirmation, and persistent-watchdog readback. The successful apply keeps its rollback lease armed.
- Isolated Docker lab passes the synthetic auth-burst through production detector/planner/adapter, confirms source blocking, lease armed, recovery, and separate TTL expiry. Watchdog itself is mocked; this does not activate host blocking.
- Latest checks: 289 tests passed (1 skipped), Ruff and mypy passed; systemd, config JSON, and deployment shell syntax checks passed.
- Live host readback: service active as unprivileged `serverroamer`, no `CAP_NET_ADMIN`; current shell cannot read its root-protected runtime config or private state directory, so config presence/content must be verified by an administrator. `/opt/serverroamer` exists; rollback helper/unit are not installed. No host firewall rules were changed. Blocking is not active.

## Next work

1. Run the full suite after today's code changes.
2. Validate adapter and persistent rollback watchdog together in a disposable VM, including expiry, reboot/restart, allowlist and recovery behavior.
3. Only after that, consider a separately authorized host deployment with valid config, reviewed management allowlist and verified out-of-band recovery.
4. Improve measured detection coverage and add validated web-layer mitigation, monitoring, independent audit storage, and staging/recovery procedures.
5. Keep multi-host/fleet control as later work; do not claim universal protection.

Current status and remaining work are in `CURRENT-STATUS.md`; this file is the concise project progress report. Technical implementation guides are separate references, not alternate status reports.
