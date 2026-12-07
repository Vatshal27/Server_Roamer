# ServerRoamer Architecture and Support Matrix

## Current implemented scope

- Linux collectors: configured authentication log; optional SSH-auth journal; configured Nginx combined and Caddy JSON access logs; TCP listeners and bound UDP sockets for IPv4/IPv6 from `/proc/net`; best-effort inode-to-process mapping; load and memory gauges.
- Normalized events retain validated peer address, method, query-free path, status, timestamp, severity, and explanation. Request bodies, cookies, query values, command lines, and credentials are not collected.
- Deterministic auth-failure and per-peer HTTP request-count thresholds use source timestamps, bounded fingerprint deduplication, configured windows, listener baseline diff, and alert cooldown.
- Operation: `--once`, `--monitor`, `--status`, SIGINT/SIGTERM shutdown, JSON-line output.
- Persistence: local state and chained audit JSONL, restrictive permissions, symlink/FIFO/hardlink defenses, writer locks, fsync, bounded records, and explicit size/retention policies. Local hash chains are not immutable against host administrators.
- Optional `--inventory-sites` counts configured Nginx/Apache/Caddy virtual-host blocks. It does not prove DNS, TLS, reachability, or completeness.
- Read-only OS package update inventory; optional exact-pinned Python requirements audit. Neither installs fixes or proves exploitability.
- Response planning in current source: CLI dry-run proposals require `response.enabled=true`, a syntactically valid management CIDR and `recovery_confirmed=true`. They represent high-severity authentication bursts and HTTP request bursts meeting a separate minimum count. Proposals include IP family, TTL, table/set, and reason. Candidate IPs must be public and not allowlisted. This config enables only previews, never enforcement.

## Product intent

The project is intended to grow into a local-first host protection layer that watches a Linux server's ports and configured website signals, detects supported attacks, and mitigates them through narrow, reversible controls. A multi-host/network control plane is a later stage. The current live service remains monitor-only. The latest source can propose reason-tagged HTTP/auth response candidates, but those changes are not deployed and no firewall action occurs.

## Support and limitations

| Area | Current behavior | Known limitation |
|---|---|---|
| OS | Linux | `/proc` socket collector; other platforms unsupported |
| Auth log | Explicit file plus optional journald | Distro formats vary; durable cursor/rotation recovery incomplete |
| Nginx/Caddy | Configured access-log parsing | Requires correct paths and trusted client-IP/proxy configuration |
| HTTP detection | Per-peer request-count heuristic | No payload inspection, inline WAF, botnet correlation, distributed aggregation, or measured operational false-positive rates |
| DDoS | Per-peer request-count heuristic | Cannot stop traffic saturating the upstream link; provider/CDN mitigation required |
| IP attribution | Validated IP parsed from configured logs | NAT/shared proxies and untrusted forwarding headers create ambiguity |
| Site inventory | Opt-in configured vhost parser | Not proof of DNS/TLS/reachability; containers and generated/external configs may be missed |
| Vulnerability prevention | Read-only OS update/package support counts | Not a complete CVE scan, exploitability verdict, application scan, or patcher |
| Response planner | Dry-run public auth/web proposals; isolated labs can exercise synthetic enforcement | No production firewall action should be inferred from lab/AI test results |
| AI testing interface | Strict local JSON decision; five fixed defensive scenarios; JSON result evidence | Manual Colab file exchange; no API/tunnel/remote execution; real systemd broker and watchdog lifecycle unverified |
| Port inventory | TCP/UDP IPv4/IPv6 socket view | Namespace-local; process attribution may be hidden; bind address is not proof of public reachability |
| Control plane | CLI, local files, systemd journal | No remote administration, fleet controller, or network policy distribution |
| False positives | Configurable thresholds and cooldown | Must be evaluated against reviewed benign/attack replays before enforcement |

## Enforcement safety gates

Before any live firewall action, define the intended exposure policy and management recovery path; use a separate least-privilege enforcement component; own a narrow nftables table/set; validate addresses and rule schema; apply atomic bounded-TTL updates; protect management/allowlisted sources; enforce per-source/global caps; provide cleanup and an independent rollback watchdog; log decisions; and prove recovery in disposable VMs. Do not enable default-deny without an explicit service/port allowlist. A web proxy/WAF integration is separate from host firewall source blocking.

## Event and detection contract

Collectors emit bounded `SecurityEvent` records. Detection is deterministic and side-effect free. Collectors and detectors do not invoke firewall commands. Source data is untrusted; any future forwarded-address support must specify a trusted proxy chain. Every mitigation proposal must identify its signal, confidence/threshold, observation window, and residual uncertainty.

## Roadmap gates

1. Finish durable log cursor/rotation handling and accurately report source coverage gaps.
2. Build reviewed benign/attack replay sets; measure precision, recall, latency, resource cost, and missed-collection behavior.
3. Threat-model a least-privilege local enforcement adapter, then test atomic updates, TTL expiry, allowlists, lockout recovery, rollback, reboot, crash, and IPv4/IPv6 in disposable VMs before considering staged automation.
4. Treat authenticated multi-host control plane and upstream DDoS integrations as separate later projects with independent trust, failure, and recovery design.

No universal attack-prevention or availability guarantee is supportable. Claims must name the tested threat class, configuration, environment, assumptions, and remaining risks.
