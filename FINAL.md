# ServerRoamer — Final Technical Design and Release Requirements

**Consolidated: 7 December 2026**

This document defines the intended complete product, its architecture, operational boundaries and remaining release requirements. It is not a declaration that development or production validation is complete. [PROGRESS.md](PROGRESS.md) is the authoritative record of observed implementation status; [README.md](README.md) contains the public overview and operational quick start.

## 1. Product objective and scope

ServerRoamer is designed as an independent security layer for Linux servers. It should continuously observe configured services and security signals, detect supported suspicious behavior, apply narrowly scoped and reversible mitigations when authorized, and preserve auditable evidence. The initial deployment is local-first; a separate gateway can protect a backend while a local agent provides host-specific visibility. Multi-host control is a later authenticated integration, not a prerequisite for the current system.

The current supported development scope is Ubuntu/Debian, systemd, Python 3.11+ and nftables. The defense engine is deterministic and does not depend on an LLM. Windows, ML training and centralized fleet control are deferred. SentinelAI may eventually supply reviewed vulnerability findings as remediation context; it remains a separate project, and scanner findings must not automatically become firewall actions.

ServerRoamer cannot guarantee prevention of every vulnerability, zero false positives, constant availability or recovery from upstream link saturation. It is not a replacement for secure application design, dependency patching, a provider/CDN mitigation service or incident response.

## 2. End-to-end architecture

| Component | Responsibility | Trust boundary |
| --- | --- | --- |
| Local observer | Configured host/log collection and source health | Dedicated unprivileged service identity |
| Normalizer and detector | Bounded events, deterministic rules, thresholds, cooldown and provenance | Logs and network input are untrusted |
| Policy engine | Alerts and strictly scoped response proposals | Explicit configuration and operator authorization |
| Response broker | Independent evidence validation and approved temporary source mitigation | Restricted Unix socket; separately privileged service |
| Firewall and rollback guard | Owned nftables table/set, TTL, readback and recovery | Host kernel; protected durable rollback state |
| HTTPS gateway | Request policy and forwarding to an approved backend | Explicit listener, host, routes, TLS and backend identity |
| Protected backend | Application-specific authentication, authorization and input validation | Unix-socket permissions or private authenticated network |
| Audit layer | Primary evidence, unique events and privileged action records | Protected local files; separate trust needed for immutable evidence |
| Independent evidence service | External checkpoint/receipt and heartbeat monitoring | Separate administrative authority; not yet verified live |

### Event and response lifecycle

1. Load a reviewed, schema-validated configuration. The default observer does not change firewall state.
2. Collect bounded configured sources with timestamps, source health, freshness and completeness information. Unavailable sources must not be interpreted as evidence that no attack occurred.
3. Normalize fields and redact sensitive data; attach provenance, peer identity confidence and stable deduplication/replay fingerprints.
4. Evaluate deterministic rules over bounded windows. Record the rule, evidence, threshold, severity and limitations. Keep unsupported attack classes explicitly untested.
5. Produce an alert or dry-run proposal. Before privileged response, check policy approval, collection health, evidence correlation/freshness, source address suitability, management exclusions, caps, cooldowns and recovery prerequisites.
6. The broker independently validates the request and evidence, reserves replay state, verifies the rollback guard, and applies only an authorized owned-table update. Kernel readback is required before recording a successful action.
7. Record the outcome, evidence reference, policy version, expiry and failures. Keep recovery armed if mutation/readback is uncertain. Verify expiry and cleanup rather than assuming success.
8. On stop, shutdown or recovery, remove only the verified ServerRoamer-owned table when appropriate and confirm cleanup before clearing the durable marker. The full lifecycle requires actual service/VM verification.
9. Where independently administered evidence storage is configured, deliver approved minimal records and verify receipts and checkpoint continuity outside the protected host.

## 3. Monitoring and detection design

### Host and network visibility

- Enumerate TCP listeners and bound UDP sockets across IPv4/IPv6, with socket inode and best-effort PID/process attribution. Inventory is namespace-local and does not prove public reachability through NAT, routing, cloud ACLs or container networks.
- Monitor configured authentication and access logs, resource/storage pressure, package-update signals and selected file/process/network state.
- Count configured Nginx, Apache and Caddy virtual hosts under bounded explicitly configured roots. Verify includes and parser behavior against representative production configs. DNS, TLS, proxy reachability and external load balancers are separate checks.
- Expand visibility through a separately reviewed inventory service rather than granting the main observer root or network-admin capabilities.
- Report source errors, stale data, incomplete parsing, restricted `/proc` visibility and truncated collection. Hidden resources may not be countable.

### Extended monitoring configuration

Illustrative fragment only; merge reviewed values into a valid existing configuration rather than replacing it:

```json
{
  "extended_monitor": {
    "web_indicators": true,
    "files": [],
    "process_names": [],
    "tcp_connection_limit": 0
  }
}
```

The documented extended-monitor implementation accepts at most 32 file baselines, each with an absolute path, lowercase 64-character SHA-256 digest and four-digit octal mode. The file size limit is 1 MiB; final-component symlinks are rejected and file identity is checked around reads. Use reviewed trusted paths and digests. These are mismatch alerts, not filesystem write prevention.

Watched process names are bounded exact Linux `comm` names (up to 32, each 1–15 characters using the documented allowed characters), not command-line malware classification. The collector reads at most 4,096 visible process entries. `tcp_connection_limit` is 0–10,000; zero disables it. It measures aggregate visible established TCP sockets, not per-client scanning or request rate. Validate thresholds against legitimate workloads.

Web indicators for XSS, SQL injection, command injection and traversal derive from configured logged request targets. They retain bounded indicator labels rather than raw query values; they do not inspect browser execution, databases or arbitrary request bodies. Upstream logs may still retain sensitive query content. These indicators remain advisory; no automatic production HTTP source blocking is established.

### Detection-quality requirements

- Bound collection by bytes, time, record count, window and memory. The earlier auth/HTTP window design is bounded to 3,600 seconds to fit deduplication/history policy.
- Validate durable file/inode offsets, truncation, rotation, bounded replay and log-access ACL persistence. Do not assume repeated tail reads are lossless.
- Measure threshold boundaries, ordinary activity, shared NAT/CDN clients, distributed sources, clock skew, missing data and false positives using a representative reviewed corpus.
- Trust forwarding headers only from explicitly configured trusted proxies; IP addresses and geolocation are not reliable identities. Never enforce location-only or broad country bans.
- Keep raw credentials, request bodies, cookies and query values out of security evidence; cap and redact hostile input before logging errors.

## 4. Firewall and host protection

The default inbound policy must not silently become default-deny. Inventory cannot determine which existing listeners should be public. A separate approved service/port allowlist and verified out-of-band management access are required before any general inbound policy change.

The supported guarded response targets qualifying SSH authentication bursts with short-lived single-source blocks. The monitor sends a strict bounded request via the mode-0600 socket. The broker validates peer identity and recomputes policy from protected configuration; it never accepts arbitrary shell commands or nftables text. Request digests and observer-originated fingerprints alone cannot authenticate genuine events.

The later production socket-path design independently checks fresh OpenSSH journal metadata and source-specific cursor fingerprints, persists replay reservations in a private SQLite ledger, records privileged actions separately and checks structured nftables output. The plain auth log alone is insufficient to authorize this path. Missing suitable journal records must cause refusal. Synthetic workers and direct operator paths are not equivalent to the production journal path. Reserving evidence before mutation may consume it even when the action fails; audit and kernel mutation are not a single transaction. Element readback is not complete rule-semantics verification.

The adapter must protect management CIDRs and explicit allowlists, use family-correct timed sets, cap TTLs and entries, preserve unrelated rules, check ownership and arm durable rollback before mutation. The unprivileged observer must not acquire `CAP_NET_ADMIN`. The guard must remove only the marked owned table and verify removal; real crash, reboot, service stop and recovery behavior remain release gates.

Application sandboxing, service-user separation, strict writable paths and restricted capabilities limit impact for supported services. File integrity and process-name alerts alone do not prevent arbitrary execution, privilege escalation or host compromise. Patching requires a separate reviewed package-management workflow with backups and recovery.

## 5. Gateway and production backend onboarding

The current local gateway enforces selected HTTP host, route, method, body-size, rate and connection policies. The earlier plain-text GET prototype is historical; the dynamic Nginx gateway is the current design. A blocked policy violation is not evidence that an underlying application vulnerability was fixed. Application-specific JSON validation is implemented only for the demonstration backend and must not be imposed universally on unrelated applications.

Two supported design patterns are:

- **Same host:** TLS gateway with a private Unix-socket backend and reviewed socket/directory permissions. Restrict the backend's network access and service privileges where compatible with its requirements.
- **Separate hosts:** gateway with a private authenticated backend transport using mTLS and verified peer/certificate identity; network ACLs must deny direct unapproved access. Isolated mTLS tests passed, but real physical separation has not been verified.

Production onboarding requires the actual application address/socket, DNS/hostnames, route and method inventory, legitimate body/content types, cookies/authentication requirements, upstream trust policy, production TLS certificate/key and backend health/recovery plan. Do not infer these from the local demo. Verify WebSockets, streaming, redirects, headers and other required application behavior if used; unsupported semantics must be explicitly documented.

Before traffic migration, verify:

- Application routes and legitimate requests work; expected denial paths do not reach the backend.
- Direct access and alternate listeners cannot bypass the gateway; include alternate network paths and namespaces in the check.
- Public/client-facing and private backend certificate identities, trust chains, renewal and failure behavior are correct.
- Rate/connection thresholds suit real users and recover after expiration without excessive false denials.
- Gateway telemetry is bounded, protected, rotated and ingested by monitoring; verify permissions and log rotation recovery. Distinguish gateway decisions from application-level rejection.
- Backend unavailability produces the intended failure behavior and a rollback path restores legitimate service without exposing the backend.

The demonstration gateway is loopback-only and uses a local test certificate. A production deployment is not complete until the actual application, trust configuration and reachability boundaries have been validated.

## 6. Audit, retention and independent evidence

The primary hash-chained audit, continuity metadata and sealed archives support local verification. A separate unique audit deduplicates recurring events by stable identity and retains its own chain. Existing approved rolling retention limits the primary active audit to 10 MB and explicitly permits loss of older records; sealed archives are not automatically removed by this choice. The unique audit's long-term growth management is deferred. Do not silently change either retention policy or treat audits as cache.

The unique file currently uses local chain verification and file-level synchronization; this does not establish externally authenticated continuity. A compromised local administrator could rewrite or truncate a chain and its local metadata. The privileged broker audit also has its own integrity and retention limitations.

### Independent checkpoints

Retain the generated unique-audit checkpoint on separately controlled storage, and verify against the retained independent copy later. A checkpoint kept only on the same host is not independent. Protect checkpoint provenance, time, record count and head hash. Never publish actual hashes, private evidence or local report files unnecessarily.

### Optional remote immutable storage

The repository includes CloudFormation templates for an S3 Object Lock COMPLIANCE bucket and a scoped workload role. Template lint and mocked request-contract tests passed historically; no live bucket, workload role or provider authorization has been demonstrated.

For an independently administered evidence service:

1. Provision versioning and Object Lock COMPLIANCE retention in a separate security account; review retention and costs. Use the scoped workload role from `deploy/remote-worm-role-policy.yaml`, not embedded static credentials.
2. Install the optional remote-WORM integration, configure the approved endpoint/bucket/role, seal segments under reviewed retention and schedule explicit synchronization. The existing CLI provides explicit sync/verify operations; do not assume automatic upload/rotation scheduling.
3. Verify actual upload, exact object version, readback, retention/deletion denial, scoped role denial, retries, races and partial-write recovery in a non-production account. S3 API compatibility is not proof of immutable retention.
4. Monitor receipts, sequence, missing/late heartbeat, forks, denied access and policy changes independently. Reconcile local retention with verified delivery so required evidence is not pruned before preservation.

Even remote immutable storage cannot prove that a compromised host collected all events or continued uploading. Separate cloud administrators and recovery authorities from the host trust boundary. External alerts require an explicit destination and secret-management decision; no automatic external telemetry export should be assumed.

## 7. Evaluation methodology

The evaluation goal is to compare a documented baseline application with the same application behind ServerRoamer under controlled, authorized conditions. Keep experimental targets separate from production, isolated from public networks and host privileges, with no unrelated host mounts or Docker socket access. Preserve an independently observable application-side outcome rather than relying on defense logs alone.

| Category | Required outcome evidence |
| --- | --- |
| Authentication abuse | Alert correctness, scoped response and recovery without management disruption |
| Request-rate abuse | Allowed/denied requests, backend reachability, quota recovery and legitimate traffic impact |
| Injection and traversal | Application-specific security outcomes, detector evidence and any verified mitigation |
| Access control | Application authorization outcomes, not merely gateway route denials |
| File/process/network activity | Correct observed signals, visibility limitations and any specific supported prevention |
| Audit integrity | Tamper detection, continuity and independent checkpoint verification |
| Failure/recovery | Expiry, backend failure, service restart, reboot and rollback with legitimate traffic preserved |

Compare equivalent target configurations and initial state. Record supported test scope, ground-truth outcome, detection, mitigation, false positives, misses, latency, resource use and recovery. Keep synthetic, benign-policy and real exploit results separate. A prevented request must not be counted as a prevented exploit unless its exploit outcome is independently established. Report precision/recall only when appropriate labeled data and denominators exist; untested classes remain unknown.

WhiteRabbitNeo is the designated external model for future controlled adversarial evaluation, not a defensive model. The historical local interface accepts a fixed schema with approved scenario IDs and structured results; it does not execute generated commands or connect to the production broker. The original five scenarios were threshold, allowlist, namespace expiry, false-positive and audit-integrity checks. Later defensive checks covered a wider registry. Model loading and scenario selection do not constitute actual attacks. There is no implemented model-driven exploit execution interface and no measured exploit prevention rate. The public runtime does not require the test interface, Colab notebook or lab reports unless package dependencies explicitly reference them.

## 8. Remaining release gates

The latest actual results are recorded in [PROGRESS.md](PROGRESS.md). The following is the consolidated acceptance checklist, not a new set of already completed tasks.

| Priority | Work still required | Acceptance evidence |
| --- | --- | --- |
| 1 | File baseline review | Investigate account consistency return code, confirm authorized user/group changes and installed source, approve trusted replacement baselines explicitly |
| 1 | Independent audit checkpoint | Off-device retained copy and independent verification |
| 1 | Reboot and service recovery | Boot identity changed, required units healthy, telemetry and audit continuity verified, rollback behavior checked |
| 1 | Sustained resource observation | Representative longer-duration CPU, memory, disk, source error and gateway latency data; include unique-audit growth |
| 2 | Real backend and production TLS | Reviewed application contract, correct certificates, intended routes and legitimate traffic verified |
| 2 | Independent backend isolation and gateway rollback | No bypass under actual network topology; controlled failure/rollback confirmed |
| 2 | Production SSH response | Genuine authorized journal evidence through the actual socket-activated broker and owned-table readback; safe expiry, rollback and management access verified |
| 3 | Broader application/host protection | Threat-specific supported controls, known blind spots and independent validation; no universal claim |
| 3 | Adversarial evaluation | Authorized isolated evaluation with baseline comparison and independently verified outcomes; WhiteRabbitNeo execution integration remains unimplemented |
| 3 | Collection and detection quality | Durable rotation/replay behavior, explicit gaps, representative measured precision/recall and false positives |
| 4 | Release and operational hardening | Supported platform matrix, packaging/update/uninstall, reviewed recovery, independent security review, private evidence management |

Account/group backups are useful for investigation but are not trusted integrity baselines. Use read-only checks (`sudo pwck -r`, `sudo grpck -r`, `sudo diff /etc/passwd- /etc/passwd`, `sudo diff /etc/group- /etc/group`) and review locally; do not publish account details. The installed CLI matching the repository is evidence of version agreement, not proof of source integrity against every attacker. Approve changes only after establishing legitimacy.

Operational verification must exercise full disk, inaccessible files, malformed logs, replay, concurrent writers, clock skew, service failure and abrupt shutdown in an appropriate staging environment. Validate actual systemd and kernel behavior before relying on recovery. The 40-second resource sample does not satisfy a sustained-performance gate. Do not modify live firewall policies simply to obtain a passing result.

## 9. Deferred development and future direction

- Unique audit retention/scalability remains deferred under the existing operator decision; monitor storage and scan cost without silently changing behavior.
- ML profiles are preserved but disabled. Earlier baseline requirements specified real authorized telemetry, private storage and at least 100 samples at 60-second intervals; sample count alone does not prove representative coverage. No fabricated training baseline or new defensive LLM is required.
- Native Windows support is a separate milestone, requiring platform-specific service, log, firewall, permission and recovery adapters.
- Fleet control should distribute signed/versioned policy over mutually authenticated channels, with host identity, tenant isolation, replay protection, key rotation, bounded expiry and safe offline operation. It must not become arbitrary remote root/firewall control.
- Upstream provider/CDN DDoS mitigation, independent health/heartbeat notifications and optional SentinelAI finding import are separate integrations requiring review.

## 10. Release claims and repository hygiene

The current deployment demonstrates a working local security observer and permanent HTTPS policy gateway. It does not yet demonstrate a production-protected application, actual production SSH blocking, independent physical server isolation or general exploit prevention. Use only scoped, observed claims in public documentation.

Keep the public source, required deployment files, example configuration, packaging metadata and the three consolidated root documentation files. Exclude secrets, private telemetry, local state, virtual environments, archives and experimental outputs. If excluding development tests or lab modules from GitHub, verify production imports, CLI entry points, installation scripts and CI references first; an ignored file is not automatically unnecessary. Keep any required executable dependencies even when they have a test-related name. Review existing tracked files separately because `.gitignore` does not untrack them.

Do not publish live configuration, account details, audit chain heads, raw reports, credentials or certificate private keys. A clean public repository is a packaging decision, not a substitute for security validation.
