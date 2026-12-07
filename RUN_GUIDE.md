# ServerRoamer Run Guide

A standalone, beginner-oriented guide to the existing Linux observer, local audit, isolated firewall labs, and the restricted WhiteRabbitNeo decision/result exchange.

Important status: laboratory blocking happens only in a disposable network namespace/container. It does not establish that this host is protected. Automatic host blocking is not verified; do not add `CAP_NET_ADMIN` to the observer. See `CURRENT-STATUS.md` before any operational change.

## A. Project overview

ServerRoamer is a local-first Linux server security observer. The current monitor reads configured authentication/access logs, inventories sockets and selected host resources, detects simple bursts and changes, records audit events, and reports through the systemd journal. It has deterministic detection and a dry-run response planner. Separate guarded nftables code and the Docker lab can exercise temporary blocks in an isolated environment.

Major components:

- `src/serverroamer/collectors.py`: bounded, read-only log, socket and resource collection.
- `src/serverroamer/detection.py`: explainable thresholds and alert cooldowns.
- `src/serverroamer/store.py`: local state and hash-chained audit storage/checks.
- `src/serverroamer/cli.py`: monitor, one-shot, diagnostics, audit and scan commands.
- `src/serverroamer/response.py`, `automatic_response.py`: response plans, restricted Unix-socket broker logic and guarded nftables adapter. Do not mistake source code for an installed/running broker.
- `src/serverroamer/blocking_lab.py`: timed firewall test in a new user/network namespace.
- `src/serverroamer/blocking_docker_lab.py`: disposable Docker nftables test with no host networking, read-only root FS, only `NET_ADMIN`, resource bounds and unique-image cleanup.
- `serverroamer-ai-test`: local fixed-registry scenario interface consuming `decision.json` and writing `test_results.json`.

Production monitoring and lab testing are separate. The five AI scenarios use synthetic fixtures except `block_expiration`, which invokes the existing network-namespace firewall smoke test. The Docker lab is a separate more realistic disposable-container test. None is a production attack, live host enforcement, or accuracy benchmark. Audit chain integrity is local tamper evidence, not immutable storage against root.

## B. Prerequisites

Supported platform: Linux (Ubuntu/Debian are the documented deployment targets). Python 3.11+ is required by `pyproject.toml`; Python 3.14.7 was present in the development session. Base Python runtime has no third-party dependencies.

For development and the AI interface:

- Python and `venv`; repository development tools are Ruff, mypy, Bandit, pip-audit and cfn-lint as listed in `pyproject.toml` / `requirements.txt`.
- Docker Engine/CLI on Linux for the Docker lab. The daemon grants powerful host access; inspect the Dockerfile and launcher first. The container itself uses `--network=none`, `--read-only`, drops all caps except `NET_ADMIN`, bounds CPU/memory/PIDs and is removed after the run.
- The namespace lab requires `/usr/bin/unshare`, `/usr/sbin/nft`, and Linux user/network namespace support; it does not use sudo.
- No GPU is needed for local ServerRoamer, its tests, or the interface. Colab GPU is optional for WhiteRabbitNeo inference.

Host service installation/updates require an administrator and `sudo`, but those scripts modify system state. They are not needed for this interface and must not be run as part of lab testing. Do not run response apply commands from this guide.

## C. Installation and initial setup

### Source checkout / development environment

Ubuntu terminal, from repository root:

```sh
cd /home/vatshal-mehta/Vatshal/ServerRoamer
python3 --version
python3 -m venv .venv
.venv/bin/python -m pip install --no-deps -e .
```

Creating `.venv` and installing the editable package modify only the checkout environment. To run optional developer tools, install the project extras only if appropriate for this machine; network package installation is not required to run the base observer.

### Configuration

`config.example.json` is a development example; it is not the production runtime config. It sets response/enforcement off and inbound firewall policy off. For a local observer copy, use an ignored local filename (for example `config.json`) and review all log paths, state/audit paths and permissions. Do not put credentials into tracked files. The config parser rejects unsupported options.

### Fresh installation versus update

Fresh installation: `sudo sh deploy/install-serverroamer.sh` is a privileged, system-changing action. It installs files/units and creates protected runtime config. It does not start the observer, but manages system units and the rollback guard. Review the script and host-specific configuration first. Do not use for this lab workflow.

Existing installation: `sudo sh deploy/update-serverroamer.sh` is also privileged and system-changing. It backs up and replaces installed source/units, preserves runtime config except explicitly requested retention migration, reloads/enables units and restarts the monitor. Do not run unless you intend a host update and have reviewed its effects. `--enable-rolling-audit` additionally accepts permanent loss of older active audit records.

Neither installation method by itself proves automatic blocking operational. Host rollout remains gated by current status and explicit operator review.

## D. Running ServerRoamer

Ubuntu terminal, repository root, local config:

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --once
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --monitor
```

`--once` collects a single cycle. `--monitor` repeats until SIGINT/SIGTERM. Stop a manually launched monitor with Ctrl-C. These commands do not install or control the host service.

System service commands below are host operations and require sudo. Read-only status/log commands inspect host state; start/stop/restart change state.

```sh
systemctl status serverroamer.service --no-pager                 # read-only
journalctl -u serverroamer.service -f                            # read-only live logs
sudo systemctl stop serverroamer.service                         # changes service state
sudo systemctl start serverroamer.service                        # changes service state
sudo systemctl restart serverroamer.service                      # changes service state
systemctl status serverroamer-response.socket --no-pager          # read-only
systemctl status serverroamer-response.service --no-pager         # read-only
```

Only run systemctl commands against the actual host after authorization. The socket being “active” in systemd does not prove the pathname exists or the broker can enforce; verify service logs and the actual socket path.

Manual read-only scans (local config):

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --security-status
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --diagnose
```

The package inventory is read-only and does not install fixes. No production `--apply-response` command is provided here.

## E. Audit and monitoring

For local config paths, use the configured audit path; example defaults place state/audit under `./var/serverroamer/`. Production path is administrator-configured, commonly `/var/lib/serverroamer/`.

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --verify-audit
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --audit-retention-status
```

Both are read-only. `--rotate-audit` changes local files and should only be run after reviewing retention and backups:

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --rotate-audit
```

Sealed audit files are adjacent to the configured active audit and end in `.sealed`. Use `--audit-retention-status` to list and verify local archives. Review an archive without modifying it:

```sh
less ./var/serverroamer/audit.jsonl
ls ./var/serverroamer/audit.jsonl.*.sealed
```

Rolling retention (`rolling_delete_oldest`) requires explicit data-loss acknowledgment and can permanently evict older records while breaking historical continuity; sealed archives are not automatically deleted. Never delete audit/checkpoint files as routine cleanup. Local chains are not immutable against host root. Remote WORM is optional and is not configured by the example.

Read-only host firewall inspection, if available to an authorized administrator:

```sh
sudo nft list ruleset
sudo nft list table inet serverroamer
```

These require root and only inspect rules. Do not run commands that add/delete/flush rules while using this guide. An owned ServerRoamer table may not exist; absence is not proof that the host is otherwise safe.

## F. Running the isolated laboratory

Run unit tests from repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

Static checks:

```sh
.venv/bin/ruff check src/serverroamer tests
.venv/bin/mypy src/serverroamer
systemd-analyze verify deploy/systemd/serverroamer.service deploy/systemd/serverroamer-firewall-rollback.service deploy/systemd/serverroamer-response.service deploy/systemd/serverroamer-response.socket deploy/systemd/serverroamer-security-scan.service deploy/systemd/serverroamer-security-scan.timer
sh -n deploy/install-serverroamer.sh
sh -n deploy/update-serverroamer.sh
```

The two shell commands above only parse scripts; they do not execute them.

Synthetic namespace lab (no sudo; requires namespace support and nft):

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.blocking_lab
```

Docker lab (Docker daemon access is privileged; but the lab uses no host networking and does not change host firewall):

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.blocking_docker_lab
```

A successful Docker result means the specific synthetic auth-burst/drop/cleanup flow passed inside its own disposable container network namespace. It does not prove the systemd broker/watchdog lifecycle or live-host protection. A failure is reported as unavailable/failure; no success should be inferred. The lab cleans its own marked table and unique image. Check for the exact disposable images/container after a failed run; do not delete unrelated Docker resources. The known `book-tool-db-1` is unrelated and must be left alone.

## G. Running WhiteRabbitNeo (Google Colab)

This repository does not contain the Colab notebook or model-loading code. Use the already-tested WhiteRabbitNeo notebook/workflow; do not paste remote execution credentials or expose the host. The model side should emit only a scenario decision JSON; it must not produce shell commands or targets.

For a fresh Colab setup, use a GPU runtime if available and a Transformers/bitsandbytes stack supported by the chosen model revision. Exact Colab package versions and model-loading code are not present in this repository, so install only the versions specified by the notebook/model documentation you actually use. Four-bit quantization and GPU inference were reported by the operator as tested, but are not validated by this local codebase. Keep scenario selection constrained to the five IDs in section H. Repetitive generation is a known model limitation: validate the JSON, reject extra fields, and do not interpret repeated text as extra authorization.

Workflow: write `decision.json` in Colab, download it, transfer manually to Ubuntu; run the local interface; inspect actual `test_results.json`; upload that result manually to Colab for analysis; request another allowed scenario if useful. No API, tunnel, SSH control channel or remote execution is implemented.

## H. Integrated AI testing interface

Ubuntu terminal, repository root:

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.automatic_response --help
PYTHONPATH=src .venv/bin/python -m serverroamer.automatic_response --decision decision.json --results test_results.json
```

The exact module CLI is `--decision PATH --results PATH [--timeout SECONDS]`. Decision JSON schema is exactly:

```json
{"schema_version":1,"scenario":"detection_threshold"}
```

The file `decision.example.json` is a valid starting template. Extra fields, duplicate JSON keys, malformed JSON, unknown scenario IDs, URLs and commands are rejected. Fixed registry:

- `detection_threshold`: synthetic 10-failure versus 9-failure threshold check.
- `allowlist_validation`: dry-run candidate removed by a synthetic management allowlist.
- `block_expiration`: existing isolated user/network namespace firewall test; performs actual test firewall operations only inside that namespace. It may fail if `unshare`/nft capabilities are unavailable.
- `false_positive_check`: two synthetic failures should create no burst/candidate.
- `audit_integrity`: temporary local audit fixture verifies, then appended tampering must fail verification.

Results include selected scenario, execution type, expected results, actual observations, pass/fail, duration and timestamp; failures include errors and are never marked pass. The CLI exits 0 on pass and 2 on fail. Docker blocking is not invoked by these scenarios; use the separate Docker command in section F. The local AI interface never connects to the production response socket.

Illustrative result only (not a run result):

```json
{"schema_version":1,"scenario":"detection_threshold","execution_type":"synthetic_dry_run","expected_results":{"10 failures create one candidate; 9 failures create none":true},"actual_observations":{"qualifying_failures":10,"qualifying_alerts":1,"qualifying_candidates":1,"below_threshold_failures":9,"below_threshold_alerts":0,"below_threshold_candidates":0},"status":"pass","duration_seconds":0.01,"timestamp":"illustrative-only"}
```

Repeat the same manual loop: select approved ID in Colab → download JSON → run interface → inspect result → upload result to Colab. Results overwrite the selected output path atomically; choose a different `--results` path if retaining prior runs.

## I. Troubleshooting

- Python import/dependency error: confirm repository root, `.venv`, and `PYTHONPATH=src`; base runtime is dependency-free. Do not install the optional WORM/development extras unless needed.
- Virtual environment: recreate only the repository `.venv` if it is broken; do not alter system Python.
- Docker permission error: confirm Docker is installed and the current user has authorized daemon access. Docker access is privileged. Do not use `--privileged`, host networking, mount the Docker socket, or change container restrictions.
- Host service failure: inspect `systemctl status` and journal read-only. Do not run installer/updater or alter units as a troubleshooting shortcut.
- Invalid config: use the validation message and compare with `config.example.json`; do not copy the example over a protected production config.
- Invalid AI decision: use only exact schema and one approved scenario from section H.
- Lab unavailable/failure: read exact error. Namespace tests may be blocked by kernel policy; Docker lab needs the daemon/nft capabilities. Failure is not a pass.
- Colab GPU/model loading: confirm selected runtime, model access/terms and compatible package versions in the notebook's documented setup. Model loading failure means no decision was produced; do not hand-edit a success result.

## J. Safety, recovery and limitations

- Production monitoring is read-only/alert-focused by default. Lab execution uses synthetic inputs and isolated networking.
- Explicit response config, management allowlist, recovery confirmation, per-service acknowledgment, root broker, rollback guard and nftables ownership checks are separate requirements. Do not infer that a configured or unit-active state means blocking works.
- Existing rollback watchdog removes only a marked owned table when invoked. The real broker/monitor/watchdog activation, restart, shutdown and reboot lifecycle has not been verified end-to-end. Do not rely on it as a tested production recovery plan.
- Observer-originated fingerprints/request IDs are not cryptographic proof that events came from genuine system logs. A compromised service account may fabricate them.
- Host status at last inspection: observer service active without `CAP_NET_ADMIN`; rollback guard active/enabled; broker unit installed but inactive; response socket reported active by systemd but its pathname absent. Runtime production config and actual host ruleset could not be read from the session. No host firewall modifications were made.
- Detection is bounded and can miss attacks or produce false positives. Host source IP rules do not inspect HTTP payloads, fix vulnerabilities or mitigate upstream volumetric DDoS. No protection guarantee is possible.

## K. Quick-start command reference

All commands below run in an Ubuntu terminal from repository root unless labeled Colab. Read-only commands are marked READ; local output/state creation is marked LOCAL WRITE. `sudo` commands may alter host state and are not part of the AI lab workflow.

```sh
# Ubuntu terminal — read-only versions/status
python3 --version
systemctl status serverroamer.service --no-pager                 # READ
journalctl -u serverroamer.service -n 50 --no-pager -o cat       # READ

# Ubuntu terminal — local checkout setup (creates .venv / installs package)
cd /home/vatshal-mehta/Vatshal/ServerRoamer
python3 -m venv .venv                                            # LOCAL WRITE
.venv/bin/python -m pip install --no-deps -e .                  # LOCAL WRITE

# Ubuntu terminal — local monitor, audit, tests
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --once
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --monitor
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --verify-audit # READ
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v

# Ubuntu terminal — isolated labs (Docker daemon call is privileged; no host networking)
PYTHONPATH=src .venv/bin/python -m serverroamer.blocking_lab
PYTHONPATH=src .venv/bin/python -m serverroamer.blocking_docker_lab

# Ubuntu terminal — AI decision/result exchange (writes local test_results.json)
PYTHONPATH=src .venv/bin/python -m serverroamer.automatic_response --decision decision.json --results test_results.json

# Ubuntu terminal — READ ONLY; root permission needed for host ruleset
sudo nft list ruleset

# Google Colab notebook — manually upload/download decision.json and test_results.json
# No command or network connection from Colab to the Ubuntu host is supported.
```
