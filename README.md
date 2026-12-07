# ServerRoamer

ServerRoamer is a local-first security layer for Linux servers. It combines continuous host monitoring, explainable detection, guarded firewall response, application-edge policy enforcement and auditable security decisions. Its purpose is to reduce exposure and mitigate supported threats without unnecessarily disrupting legitimate services or administrative access.

**Current release status (7 December 2026):** the core monitor and a permanent loopback HTTPS gateway are deployed on the development Ubuntu host. Live gateway policy enforcement, local backend isolation and gateway audit ingestion have been verified. Production SSH enforcement, real application integration and comprehensive adversarial evaluation are not yet verified. This is a working development deployment, not a production security certification.

## Capabilities

| Area | Function | Current scope |
| --- | --- | --- |
| Authentication | Configured authentication log collection and burst detection | Explainable alerts; guarded SSH source-response path |
| Network | IPv4/IPv6 TCP and UDP listener inventory, process attribution and established TCP counts | Namespace- and permission-dependent visibility |
| Web monitoring | Configured access logs and bounded injection/traversal indicators | Heuristic, alert-only indicators; not a general WAF |
| Host monitoring | Resource, storage, package and selected process/file integrity signals | Configured targets, partial coverage |
| Firewall response | Bounded, temporary source-IP drops through a separate privileged broker and rollback guard | Isolated enforcement verified; production SSH action unverified |
| HTTPS gateway | Host, route, method, body-size, rate and connection policies | Permanent local deployment; production application onboarding pending |
| Backend protection | Private Unix socket and restricted systemd service; optional private mTLS design | Local demonstration backend verified |
| Audit | Hash-chained primary audit, sealed archives, unique-event audit | Local verification; independent storage not yet verified |
| Inventory | Configured Nginx, Apache and Caddy virtual hosts; read-only package and optional dependency advisory scans | Configuration/inventory, not proof of reachability or exploitability |

ServerRoamer does not automatically patch software, guarantee detection of every attack or protect an upstream link already saturated by volumetric traffic. It complements, rather than replaces, application authorization, secure development, operating-system hardening and provider-side defenses.

## Architecture

```mermaid
flowchart TD
    A[Configured host and service signals] --> B[Unprivileged collectors]
    B --> C[Normalization and detection]
    C --> D[Policy and alert engine]
    D --> E[Local audit and journal]
    D --> F[Restricted response socket]
    F --> G[Privileged SSH response broker]
    G --> H[Owned nftables table and timed sets]
    I[Persistent rollback guard] --> H
    J[HTTPS client] --> K[ServerRoamer gateway]
    K --> L[Private application backend]
    K --> M[Gateway telemetry]
    M --> B
```

The observer does not require root or `CAP_NET_ADMIN`. The privileged broker accepts typed, bounded requests rather than arbitrary commands. The gateway applies request policies independently of the host firewall. Local monitoring continues independently of optional external evidence storage.

## Requirements

- Linux, with Ubuntu/Debian as the initial deployment target.
- Python 3.11 or newer and `venv`. The base Python runtime is dependency-free; optional integrations require their own dependencies.
- systemd for managed services; nftables for the optional guarded firewall adapter.
- Nginx and TLS credentials for the extended HTTPS gateway deployment.
- Administrative approval for host installation, service management, firewall configuration and protected log access.

Docker is used for isolated development validation, not required for the basic observer. No GPU or language model is required by the defense engine. Native Windows support, additional AI models and ML training are outside the current release scope.

## Repository overview

| Location | Purpose |
| --- | --- |
| `src/serverroamer/` | Runtime collectors, detection, policy, response, audit and monitoring modules |
| `deploy/` | Installation/update scripts, systemd units and integration templates |
| `config.example.json` | Reviewable development configuration |
| `pyproject.toml` | Python package metadata and optional dependencies |
| `PROGRESS.md` | Implementation history and verified development results |
| `FINAL.md` | Consolidated design, operational requirements and release gates |

The public repository should not include runtime configuration, credentials, private logs, audit files, local reports or generated archives. If development tests or lab-only tools are excluded from the public checkout, do not remove runtime imports or deployment dependencies; review package entry points and CI workflows accordingly.

## Quick start — local observer

From the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --no-deps -e .
```

Review `config.example.json`, copy it to a private, ignored `config.json` if that file does not already exist, and adjust only the required sources and writable state/audit paths. The example uses local development storage and may reference `/var/log/auth.log`, which may be unavailable to an ordinary user. Do not replace a protected installed configuration with this example.

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --once
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --diagnose
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --list-ports
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --monitor
```

`--once` runs one collection cycle; `--monitor` repeats until stopped. Stop a foreground monitor with Ctrl-C. Port inventory describes the visible network namespace, not the complete externally reachable attack surface. Treat unavailable or degraded collectors as coverage gaps.

### Read-only inventory and security information

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --security-status
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --inventory-sites
```

Virtual-host inventory requires explicitly configured roots and counts configuration blocks, not live websites. Package inventory does not install updates. Optional `pip-audit` dependency scanning uses a reviewed exact-pinned application requirements file; it requires advisory database access and does not establish exploitability. The project's own dependencies are not automatically the protected application's inventory.

## Managed Linux deployment

Review the deployment scripts and host-specific configuration before running privileged operations. Use the fresh installer only for a new installation and the updater for an existing one. The original installer creates the protected service configuration and units and leaves the observer stopped. The updater backs up installed files and preserves existing configuration unless explicitly requested otherwise.

```sh
# Fresh installation only:
sudo sh deploy/install-serverroamer.sh

# Existing installation only (alternative to the command above):
sudo sh deploy/update-serverroamer.sh
```

These commands change system state; they are not a procedure for enabling production firewall enforcement. Inspect the resulting configuration before starting a newly installed observer. Enter administrator credentials only at the local terminal.

Common installed locations:

- Source: `/opt/serverroamer/`
- Protected configuration: `/etc/serverroamer/config.json`
- Private state and audit: `/var/lib/serverroamer/`

### Service health and logs

```sh
systemctl status serverroamer.service --no-pager
systemctl status serverroamer-response.socket --no-pager
systemctl status serverroamer-firewall-rollback.service --no-pager
systemctl status serverroamer-inventory.timer --no-pager
journalctl -u serverroamer.service -n 30 --no-pager
```

For the extended gateway deployment, also inspect:

```sh
systemctl status serverroamer-gateway.service --no-pager
systemctl status serverroamer-local-backend.service --no-pager
```

The local backend unit is specific to the demonstrated setup; a production backend may have a different service. The response service can be inactive when its socket is idle. An active unit or socket alone is not proof of enforcement.

The demonstrated host uses a 10-second monitor interval. Package inventory normally runs daily; journal heartbeats and repeated notices are rate-limited. Do not run the observer as root to force visibility of unavailable data.

### Gateway usage

The verified local demonstration listens on `127.0.0.1:8443`, with HTTPS and a locally generated certificate. The backend is reachable through a restricted Unix socket rather than a public TCP listener. The gateway is a separate service from the distribution Nginx service.

This deployment requires a reviewed backend, compatible routes/methods, TLS trust configuration, and dedicated gateway configuration. The local certificate is not a public production certificate. The core installer alone is not evidence that the gateway has been provisioned; the extended deployment must be configured separately. See [FINAL.md](FINAL.md) for production onboarding requirements. Do not expose the demonstration gateway or vulnerable development targets to the internet.

## Auditing and evidence

For a local configuration:

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --verify-audit
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --audit-retention-status
```

For an installed service, inspect private files only as an authorized operator:

```sh
sudo ls -l /var/lib/serverroamer/
sudo less /var/lib/serverroamer/audit.jsonl
```

The primary audit, sealed archives, continuity metadata and unique-event audit are persistent evidence, not disposable cache. The installed rolling policy was explicitly approved with a 10 MB primary active-audit limit; older records can be lost under that policy. Sealed archives and the separate unique audit have their own lifecycle considerations. Do not change retention or delete evidence during ordinary cleanup.

Local hash-chain verification is not immutable protection against a host administrator. Independent checkpoints and optional separately administered Object Lock storage are described in [FINAL.md](FINAL.md).

## Operational safety

- Keep the observer unprivileged and separate from the response broker.
- Leave general inbound default-deny enforcement disabled until required services, management access and recovery are independently reviewed.
- Use explicit management allowlists, short TTLs, bounded responses, clean evidence and persistent rollback for authorized SSH source mitigation.
- Treat gateway blocks, alert-only detections and actual prevented exploits as different outcomes.
- Do not log raw request bodies, credentials, cookies or query values in ServerRoamer evidence. Review upstream/original logs separately.
- Investigate changed file baselines; never automatically trust the current content after an integrity alert.
- Keep production services isolated from experimental targets; do not grant model-generated commands access to privileged interfaces.

For read-only firewall inspection, an authorized administrator can run `sudo nft list ruleset`. No table is required to exist when there has been no qualifying action. Do not flush unrelated firewall rules.

## Documentation

- [PROGRESS.md](PROGRESS.md) — historical implementation milestones, latest observed results and outstanding status.
- [FINAL.md](FINAL.md) — target architecture, detailed safeguards, production checklist and evaluation criteria.
