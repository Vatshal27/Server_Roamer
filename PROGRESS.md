# ServerRoamer Progress

| AI test decision schema: `{"schema_version":1,"scenario":"detection_threshold"}`. Results are failures, not passes, on invalid decisions or timeouts.
- Implemented a local-first, unprivileged observer for configured authentication/web logs, listeners, system signals, package updates, and local audit integrity. It emits alerts and dry-run response proposals.
- Added an explicit one-shot `--apply-response` path gated by config approval, per-invocation acknowledgment, root, clean evidence, management allowlist, recovery confirmation, and persistent-watchdog readback. The successful apply keeps its rollback lease armed.
- Added an opt-in monitor-cycle client for a restricted root broker over a mode-0600 systemd Unix socket. The broker validates peer UID, bounded evidence, re-computes the plan from protected config, and calls the existing fail-closed nftables adapter; the operator acknowledgment remains required in the observer environment.
- Added broker validation that request IDs bind the submitted evidence and that burst counts do not exceed distinct fingerprints. This does not authenticate local log evidence: a compromised `serverroamer` process can fabricate IDs/fingerprints. Requires separate trust-boundary design before host enforcement.
- Added local `serverroamer-ai-test` CLI for strict decision JSON and a fixed five-scenario registry with structured result files; no arbitrary commands, external targets, remote API, tunnel or production socket access. Namespace expiration scenario is isolated. Full interface tests and exact scenarios still require execution after integration.
- Current Docker lab passes its isolated synthetic auth-burst detector/planner and broker-worker/production-adapter scenario; source blocking, recovery, and separate timed expiry are checked. It still does not run the real socket-activated systemd broker, monitor collection loop, watchdog, or restart/reboot path.
- Focused broker/automatic-response tests (12) pass; Ruff, mypy, systemd unit verification and deployment shell syntax pass. Docker broker-worker/adapter run passes; the available suite has 12 tests. The Docker lab does not run actual systemd broker/watchdog lifecycle or prove that observer-account evidence is authentic.
- Live host readback: service active as unprivileged `serverroamer`, no `CAP_NET_ADMIN`; current shell cannot read its root-protected runtime config or private state directory, so config presence/content remain unverified. Rollback helper/unit are installed and guard active/enabled; response socket not installed/active and installed broker missing. No host firewall rules were changed. Blocking is not active.
- Added `RUN_GUIDE.md` as standalone guide. Content is source-checked; Colab model setup is explicitly limited to the operator-reported workflow because notebook/model code is not in this repository.

## Next work

1. Extend and run the Docker lab with the live broker, synthetic monitor cycle, allowlisting, TTL, restart/failure, rollback, audit, and unaffected legitimate connections.
2. Run full suite and validate adapter plus persistent rollback watchdog in a disposable VM for expiry, reboot/restart, allowlist and recovery behavior.
3. Only after that, consider a separately authorized staging/host deployment with valid config, reviewed management allowlist and verified out-of-band recovery.
4. Improve measured detection coverage and add validated web-layer mitigation, monitoring, independent audit storage, and staging/recovery procedures.
5. Keep multi-host/fleet control as later work; do not claim universal protection.

Current status and remaining work are in `CURRENT-STATUS.md`; this file is the concise project progress report. Technical implementation guides are separate references, not alternate status reports.
