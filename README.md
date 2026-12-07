# ServerRoamer

ServerRoamer is intended to become a host-level defensive layer for Linux servers: inventory exposed ports, watch configured website and authentication signals, detect suspicious activity, and eventually apply narrowly scoped, reversible mitigations. Monitor mode is an observer; a separate, explicitly approved one-shot command can apply temporary auth-source blocks when recovery and watchdog checks pass. The live host has not enabled or verified that path. It does not filter HTTP inline, patch software, or guarantee protection against every attack.

See [FUTURE-SERVERROAMER.md](FUTURE-SERVERROAMER.md) for the end-to-end design target for a fully built ServerRoamer; it describes planned architecture, not current capability.

## Current mode

Monitor mode remains alert-only unless an operator explicitly approves and configures the restricted automatic-response broker. When armed, clean monitor cycles submit correlated auth-burst evidence over a mode-0600 Unix socket; the root broker revalidates the protected policy/evidence and applies bounded temporary source drops through the existing rollback-guarded nftables adapter. This monitor-to-broker path is not yet validated end-to-end in Docker, so do not deploy or enable it on the live host. Website/request filtering and complete protection are not provided.

The project is local-first and not a public network service. Future multi-host deployment requires a separately threat-modeled authenticated control plane.

## Current capabilities

- Bounded, read-only auth and configured access-log collection; optional systemd journal SSH auth collection.
- Explainable authentication/request bursts, new listener, resource, package-update, and storage-pressure alerts.
- TCP/UDP IPv4/IPv6 socket inventory and best-effort process attribution; namespace-local, not proof of external reachability.
- Strict bounded configuration, local state and hash-chained audit evidence, verification and sealed archive rotation.
- Optional S3-compatible Object Lock COMPLIANCE interface and explicit sync/verify commands. AWS is the default; non-AWS HTTPS endpoints can be configured explicitly. API compatibility alone does not prove immutable retention support. No provider, endpoint, bucket, or credential is configured live.
- Optional configured Nginx/Apache/Caddy virtual-host inventory. It counts configuration blocks only; it does not prove DNS/TLS/reachability.
- Daily-by-default read-only Ubuntu/Debian package update inventory. This is not an application CVE scan and does not install updates.
- Optional Python dependency advisory audit using `pip-audit`: install `requirements.txt`, then explicitly scan the selected requirements file. Findings depend on the advisory database being reachable/current; this is not a scan of arbitrary installed software, source code or exploitability.
- Dry-run temporary source-IP response proposals for severe auth bursts and configured HTTP request bursts over a separately configured volume threshold. In addition, an opt-in, explicitly approved automatic monitor-cycle broker path is under test; it is limited to correlated SSH authentication bursts and remains off by default. HTTP burst response remains dry-run only.

Alerts currently go to the local systemd journal; no external notification destination is configured. Host root can stop collection or alter local evidence. Remote WORM protects only uploaded evidence, under a separate account and retention policy. A local firewall can reduce reachable attack paths and block selected sources, but it cannot repair vulnerable applications, reliably identify every malicious request, or mitigate volumetric traffic that saturates an upstream link.

See `CURRENT-STATUS.md` for verified state and remaining work, and `PROGRESS.md` for the project progress log. Detailed implementation references remain in `PROTECTION-ROADMAP.md`, `FIREWALL-ROADMAP.md`, `ARCHITECTURE.md`, `PRODUCTION-REMAINING.md`, and deployment guides; they are not additional status reports.

## Requirements and local run

Python 3.11 or newer. Base runtime has no third-party dependencies.

```sh
cd /home/vatshal-mehta/Vatshal/ServerRoamer
PYTHONPATH=src python3 -m serverroamer.cli --config config.example.json --once
PYTHONPATH=src python3 -m serverroamer.cli --config config.example.json --diagnose
PYTHONPATH=src python3 -m serverroamer.cli --config config.example.json --security-status
PYTHONPATH=src python3 -m serverroamer.cli --config config.example.json --audit-dependencies requirements.txt
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The example config is for local development. It writes private state and audit files beneath `./var/serverroamer/` relative to the process working directory and reads `/var/log/auth.log`, which may not exist or be readable on other distributions. Restrict access to the state directory; never delete audit/state data as cache. The example lists optional web log paths disabled by default.

See [RUN_GUIDE.md](RUN_GUIDE.md) for the standalone operational guide, including the restricted local AI scenario exchange.

To create the project-local Python environment and run the safe network-isolated blocking test:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m serverroamer.blocking_lab
```

The smoke test creates and removes only a uniquely named table inside a new user/network namespace; it does not require sudo and never touches the host firewall. A successful result confirms only temporary nftables source-drop semantics in that disposable namespace, not host attack blocking.

### Disposable Docker blocking lab

To test the attack-detection plan and nftables adapter within a disposable container network namespace, with only `NET_ADMIN` added and no host networking or Docker socket mounted:

```sh
.venv/bin/python -m serverroamer.blocking_docker_lab
```

This is intended to build a unique image with an immutable ID, launch with networking disabled, a read-only filesystem, all capabilities dropped except `NET_ADMIN`, bounded CPU/memory/PIDs, and remove only the exact built image after label+digest verification. Docker daemon access is privileged; inspect the Dockerfile and launcher first. The lab uses synthetic SSH logs, production collector/detector/planner, broker worker and production nftables adapter to verify blocking/recovery inside the disposable container. It does not use host networking or the production response socket.

### Restricted AI test interface

Consumes a local `decision.json`, accepts only the five fixed scenarios, and writes structured observations to `test_results.json`. It does not accept commands/URLs/targets and never connects to the production response socket. See `RUN_GUIDE.md` for Colab exchange and exact commands; lab evidence is separate from production monitoring.

### Live response rollout status

The automatic-response broker is a draft deployment path. The observer requests action over a mode-0600 Unix socket; the separate root broker is restricted to `CAP_NET_ADMIN`, accepts only the service UID, validates bounded auth evidence, and recomputes the plan against the protected config. The unit and lifecycle have not yet been tested end-to-end in Docker/VM. Do not enable live blocking until isolated service/watchdog tests and operator review of allowlist and out-of-band recovery are complete.


## Production deployment

Review `deploy/update-serverroamer.sh` before use. It upgrades an existing install, backs up installed source/config and units, preserves the host configuration except explicitly requested retention changes, and never edits firewall rules. It enables the broker socket but leaves enforcement configuration unchanged; automatic action remains disabled unless config approval and the observer's acknowledgment gate are deliberately set. `--enable-rolling-audit` requires typing the exact acknowledgment `ENABLE ROLLING AUDIT`; it sets a 10 MB cap and accepts permanent loss of older active records while keeping an explicit continuity-loss marker. It does not remove sealed archives. Do not deploy automatic blocking until isolated lifecycle tests pass.

```sh
sudo sh deploy/update-serverroamer.sh
```

Enter any sudo password only at your own terminal prompt; never send it in chat. Then verify both service and scan result:

```sh
sudo systemctl status serverroamer.service --no-pager
sudo systemctl show serverroamer-security-scan.service -p Result -p ExecMainStatus
sudo journalctl -u serverroamer-security-scan.service -n 20 --no-pager -o cat
```

The dedicated service user has no root privileges. Ubuntu Pro ESM details remain partial because its client requires root-owned mutable state; ServerRoamer reports unknown rather than fabricating zero. Do not run the observer as root to force an ESM count. To enable Python app-dependency scans, install `pip-audit`, create a root-owned service-readable exact-pinned `package==version` file from the target application's lock, set `security_scan.dependency_requirements` to that path in `/etc/serverroamer/config.json`, and explicitly choose `--monitor-with-dependency-scan`. `deploy/app-dependencies.example.txt` shows the format only; its sample pins are not a real app inventory. The scanner uses external advisory data, installs nothing, and is not a complete software inventory or exploitability verdict.

The monitor collects every 10 seconds by default (`interval_seconds`); the package inventory timer is daily by default. It emits an immediate startup summary, then a healthy heartbeat every five minutes, plus alerts/degraded summaries no more than once per minute. Repeated invalid/missing-config notices are rate-limited to five minutes; successful reloads are logged immediately. The optional Python dependency scanner audits exact pins from an operator-provided application requirements file; ServerRoamer's own developer requirements are intentionally not staged as target-application dependencies. Monitor logs go to journald; use `journalctl -u serverroamer.service -f` or `journalctl -u serverroamer.service -n 20 --no-pager`.

## Checks

Install development tools with `pip install -e '.[dev,remote-worm]'`, then:

```sh
ruff check src/serverroamer tests
mypy src/serverroamer
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -v
bandit -q -r src/serverroamer -c pyproject.toml -f txt
pip-audit -r requirements.txt
cfn-lint deploy/remote-worm-bucket.yaml deploy/remote-worm-role-policy.yaml
systemd-analyze verify deploy/systemd/serverroamer.service deploy/systemd/serverroamer-security-scan.service deploy/systemd/serverroamer-security-scan.timer
sh -n deploy/update-serverroamer.sh
```

Passing local checks do not prove live cloud authorization, external alert delivery, production readiness, or protection guarantees. Hosted CI is defined in `.github/workflows/ci.yml` but has not run for this source tree.