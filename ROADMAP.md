# ServerRoamer — product scope and build plan

## Product goal

A server-side security agent that observes one Linux server, detects a bounded set of abnormal/security-relevant behaviors, and can apply narrowly scoped, reversible mitigations under an explicit policy. It complements SentinelAI; it does not replace static analysis, secure development, an upstream DDoS provider, or a human incident response process.

The agent is intended to reside on the monitored host and maintain continuous local vigilance. A cloud account/bucket is optional for external audit evidence; it is not a substitute for the host agent, and S3 WORM does not itself defend live traffic.

## Important limits

- No single agent can prevent every vulnerability. A host agent can detect activity and reduce exposure; it cannot reliably repair arbitrary application code or prove a server is vulnerability-free.
- IP geolocation is approximate and is not an identity signal. Do not block solely because an address maps to a location. VPNs, mobile networks, cloud NAT, proxies, and inaccurate databases cause false positives; attackers can distribute traffic across regions.
- A host firewall cannot stop a volumetric DDoS that saturates the upstream link before packets reach the host. Large L3/L4 floods require mitigation at the provider/CDN/edge. ServerRoamer can detect local symptoms and integrate with an approved upstream mitigation API later.
- Never automatically block broad networks or countries in the MVP. Any automated block must be short-lived, narrow, policy-gated, logged, reversible, and protected by admin allowlists and a recovery path.
- A blocked request is not proof that an application vulnerability was fixed. Reports must distinguish detected, mitigated, unresolved, and untested.

## Proposed MVP boundary

- Linux only, one host, one deployment mode (systemd service), and initially one firewall adapter (nftables; detect and refuse unsupported systems rather than guessing).
- Read-only monitoring and alert-only mode by default. Explicit operator opt-in is required before enforcement.
- Detect bounded signals: connection/request rate anomalies, repeated authentication failures when a supported log source is configured, resource pressure, unexpected listening ports/processes, and selected system security configuration drift.
- Local dashboard/CLI first; no mandatory cloud control plane. Minimal local state, restrictive file permissions, bounded retention, and audit logs.
- Enforcement MVP: reversible per-IP temporary rate-limit/ban only after thresholds, allowlist checks, cooldowns, and policy confirmation. Auto-expiry and a tested rollback command are mandatory. Do not add geo-based bans.
- Keep server vulnerability assessment separate: integrate an existing scanner or provide narrowly scoped checks; do not call log monitoring a vulnerability scanner.

## Build plan and effort estimate

Estimates assume one experienced engineer working full time; they are planning ranges, not guarantees. Security review and deployment-specific integration can add time.

### Phase 0 — specification and threat model (2–4 days)
- Choose supported Linux distributions, service account/privileges, input log sources, data retention, local UI/API boundary, and firewall ownership model.
- Threat-model agent compromise, forged logs, false positives, lockout, privilege escalation, resource exhaustion, and update/signing.
- Acceptance: documented data flow, permission matrix, explicit non-goals, rollback and recovery plan.

### Phase 1 — safe observer (1–2 weeks)
- Create a standalone daemon/CLI, configuration validation, structured bounded event pipeline, systemd packaging, health/status output, and local audit log.
- Collect a small set of read-only host/network metrics; support dry-run/alert-only operation.
- Acceptance: least-privilege service, no firewall changes, bounded CPU/memory/queue/disk use, survives restart, handles malformed input, and has unit/integration tests with synthetic logs.

### Phase 2 — detection and alert quality (2–3 weeks)
- Add configurable rolling-window thresholds and baselines for connection/request bursts and repeated authentication failures. Correlate signals; add cooldowns, deduplication, and explainable reasons.
- Use trusted proxy headers only when an explicitly configured trusted proxy supplies them; otherwise use the socket peer address. Do not trust client-provided forwarding headers.
- Acceptance: replay tests cover normal traffic, bursts, distributed traffic, NAT/shared-IP users, spoofed headers, clock skew, and threshold boundaries; measure false positives on a labeled local dataset before enabling enforcement.

### Phase 3 — guarded local response (2–4 weeks)
- Add policy simulation, explicit allow/deny lists, temporary single-IP rules, TTL expiry, rate limits, dry-run preview, audit trail, manual unblock, and rollback/recovery.
- Require an out-of-band/admin-safe recovery path and protect management ports/addresses from blocking.
- Acceptance: tests prove allowlisted/admin traffic cannot be blocked, rules expire, restart recovers state safely, duplicate rules do not accumulate, and any failure restores the previous firewall state. Default remains alert-only.

### Phase 4 — app-edge and vulnerability integrations (2–4 weeks)
- Integrate supported reverse-proxy/WAF or upstream mitigation interfaces where available; add an API for importing verified SentinelAI findings as remediation context, not as an automatic firewall rule.
- Add only tested, class-specific mitigations (for example, rate limits for abusive endpoints); prefer patching/configuration fixes over generic request blocking.
- Acceptance: adapter contract tests, signed/validated configuration, staged rollout, rollback, and clear distinction between alert, mitigation, and resolved vulnerability.

### Phase 5 — production hardening (4–8+ weeks)
- Independent security review, signed update/upgrade path, secret handling, compatibility matrix, packaging/repository signing, failure recovery, performance/load tests, observability, backup/restore, and deployment documentation.
- Optional multi-server management and upstream DDoS-provider integrations are separate projects, each with authentication, authorization, tenant isolation, audit, and abuse controls.

## Overall estimate

- Demonstrable alert-only MVP: about **3–5 weeks**.
- MVP with cautious reversible local enforcement: about **5–9 weeks**.
- Production-ready service with reviewed updates, operational recovery, and supported integrations: roughly **3–6 months**, depending on supported OSes and providers.

## Architecture sketch

1. Collectors: OS/process/socket/resource metrics and explicitly configured logs.
2. Normalizer: bounded schemas, timestamp/source validation, redaction, and rate limits.
3. Detection engine: deterministic rules and rolling windows first; no LLM in the enforcement path.
4. Policy engine: alert-only default, confidence/threshold gates, allowlists, cooldown, TTL, and dry-run.
5. Response adapters: initially none in observer MVP; later a single nftables adapter with transactional apply/rollback.
6. Operator surface: local-only CLI/status and audit records; authentication is required before any remote control plane.
7. Integrations: optional SentinelAI finding import and provider/CDN mitigation adapters, never assumed available.

## Security and safety requirements

- Least privilege: keep collection unprivileged where possible; isolate any narrowly privileged response helper and validate its entire request schema.
- Deny-by-default policy, operator allowlists, short TTLs, bounded rule count, maximum action rate, and an emergency disable switch.
- No arbitrary shell command execution from rules, logs, LLM output, or remote requests.
- No location-only bans, broad subnet/country blocks, or silent firewall edits.
- Audit every action and rollback; do not store raw request bodies, credentials, or unnecessary personal data.
- Alert-only defaults; staged rollout from simulation to manual approval to narrowly scoped automation.
- Network flood mitigation at host level is best-effort only; document when upstream capacity is the limiting factor.

## Product decisions and safe progression

- Initial runtime target is the current Ubuntu/Debian systemd/nftables environment, while preserving explicit unsupported-platform refusal.
- Operator intent is port visibility with all current ports remaining accessible; do not silently switch this live host to default-deny. Source-IP block policy must be a separate explicit switch with admin allowlists and recovery protections.
- Continue auth and supported Nginx/Caddy access-log coverage; web logs on the current host are not configured, so website visibility must be clearly labelled partial until actual paths/trusted proxy configuration are supplied.
- Keep the host agent local initially; treat network/fleet operation as a later authenticated control-plane project.
- Proceed in stages: measured dry-run detection, enforceable safety model, disposable-VM enforcement and rollback, then narrowly scoped staged rollout. No direct enforcement on the live host without a separate approval and recovery decision.

## Current implementation checkpoint

The project has a continuous monitor, bounded auth/web log and socket/resource collectors, per-peer authentication and HTTP request-burst alerts, local chained audit, read-only package inventory, optional configured vhost counts, and a hardened unprivileged systemd deployment. It remains an observer: the host service has no nftables capability, source-IP response proposals are dry-run only, the default inbound policy leaves ports accessible, and no website proxy/WAF or network control plane is installed. The latest checkout now proposes reason-tagged temporary source IPs for severe auth bursts and HTTP bursts meeting a separate count threshold; this is not deployed to `/opt` and does not block traffic. The host currently runs the previous source build, confirmed healthy. No universal protection guarantee is supportable; measured, scoped defenses and documented recovery are the goal.

### Immediate production gates still open

- Persistent per-inode log offsets, rotation/truncation recovery, and replayable rotation fixtures; current file tails can miss records under heavy rotation.
- Independently administered S3 COMPLIANCE bucket and workload role must be provisioned and live-tested; independent heartbeat/missing-upload monitoring and alert delivery are still required. The repository includes templates and mock-client tests only.
- Supported distro/package matrix, install/upgrade/uninstall scripts, and real unprivileged service deployment tests in a disposable VM.
- Labeled benign/attack replay corpus, detection quality thresholds, performance budgets, CI lint/type/dependency scanning, and operational drills.

## Relationship to SentinelAI

Keep ServerRoamer in its own directory and release lifecycle. Reuse SentinelAI only through a narrow, documented integration after the agent's event model and authorization boundaries are stable. A scanner finding can inform an operator; it must not directly trigger an IP block. Do not modify the existing SentinelAI worktrees as part of the ServerRoamer MVP without an explicit integration task.
