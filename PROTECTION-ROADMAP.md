# ServerRoamer protection roadmap

ServerRoamer's product goal is a local host-defense layer for Linux servers that monitor their open ports and hosted sites, detect supported attacks, and eventually mitigate them. Multi-host/network deployment is a later stage. Work toward effective protection in layers; do not state a guarantee that the software cannot substantiate.

## Phase 1 — dependable host visibility

- Inventory listeners, routes/interfaces, firewall state, namespaces and configured virtual hosts; distinguish local binds from externally reachable services.
- Robustly ingest authentication and web access logs with trusted-proxy configuration, durable cursors, rotation recovery, bounded parsing, redaction, and explicit coverage gaps.
- Add bounded resource/availability signals, security-update visibility, service/config drift, and monitoring-health watchdogs.
- Keep sensitive log content minimal; validate that no credentials, request bodies, cookies, or query values are retained.

## Phase 2 — detection that is measured

- Build replayable benign and malicious traffic fixtures covering auth guessing, scans, request floods, path traversal probes, common exploit signatures, and distributed-source cases.
- Make each detection explainable and attach severity, confidence, provenance, window, threshold, false-positive caveats, and recommended response.
- Measure precision, recall, latency, resource use, and missed-collection behavior against a representative, reviewed dataset; tune thresholds per deployment.
- Explicitly model spoofable source-IP fields, NAT/shared proxies, public/private addresses, IPv4-mapped IPv6, stale logs, and clock anomalies.

## Phase 3 — staged prevention and response

- Start with operator-reviewed host port policy: owned nftables table, explicit allowlist, SSH/management recovery path, atomic application, readback, health check, and timed rollback/watchdog. Never apply an unreviewed default-deny policy.
- Add narrow source-IP mitigation only for high-confidence, high-volume supported detections: management/allowlist exclusions, family-correct sets, bounded TTL, per-source and total caps, rate limits, idempotent cleanup, audit trail, and independent rollback.
- Keep the privileged enforcement component separate from the unprivileged observer (small root helper or tightly constrained service), with strict request schema, no arbitrary nft syntax, no shell interpolation, least capability, and adversarial input testing.
- A bounded one-shot source adapter and `--apply-response` CLI path can execute temporary auth-burst blocks when separately approved, run as root, and the persistent rollback guard passes readback. The Docker lab exercises packet blocking in its disposable container, but mocks the watchdog. Live host application, watchdog stop/reboot recovery and lockout behavior remain unverified; do not infer production readiness.
- Enforcement is not automatic in monitor mode. Current path accepts high-confidence auth-burst candidates only; HTTP/WAF defenses are separate. Validate actual nft execution, service stop/reboot recovery and lockout in a disposable VM before production use.
- The generated nftables table and timed-set rule were exercised inside an isolated user/network namespace: loopback traffic succeeded before a timed source entry and was dropped afterward. This verifies local rule semantics only; it does not verify the host namespace, management routing, service privileges, a persistent rollback watchdog, or production attack detection. Live activation remains disabled.
- Add web-layer mitigation through a supported reverse-proxy/WAF integration; host firewall IP blocking is not request filtering and can harm shared CDN/NAT users.
- Patch/remediate only through a separate package-management workflow with explicit approval, backups, health checks, and rollback. Detection alone does not repair vulnerable software.
- Validate each release first in a disposable VM and then a staging server. Test lockout recovery, service downtime, benign false positives, IPv4/IPv6, reboot persistence, crash/tamper, full disk, rollback, and operator cancellation before limited production rollout.

## Phase 4 — network deployment and operations

- Keep enforcement local to each host initially. If introducing a central controller, use authenticated mutually verified channels, signed/versioned policy, tenant/host isolation, replay protection, key rotation, offline-safe policy expiry, and explicit fail-open/fail-closed behavior.
- Separate control plane from protected servers; centralizing policy must not create a single point that can push arbitrary firewall rules.
- Add independent health/heartbeat and external alert delivery. A compromised host must not be able to erase or suppress all evidence of its own failure.
- Use separately administered remote immutable evidence storage when required; verify exact object versions, retention and receipts. Local hashes/checkpoints do not resist a host administrator.
- Plan for upstream DDoS/provider mitigation: a local firewall cannot stop traffic that saturates the host's access link before packets arrive.

## Safety and claims gate

- Define supported operating systems, traffic/log sources, network namespaces, web stacks, threat classes, and known blind spots.
- Require security review, threat modeling, staged adversarial testing, rollback/recovery drills, monitored false positives, and signed/controlled updates before claiming a specific protection capability.
- Describe guarantees only narrowly: which threat, configuration, environment, tested version, and assumptions are covered. No system can guarantee prevention of every attack, availability, or zero false positives.
- Current release: observer remains alert-only; a separately invoked, tightly gated one-shot path can block qualified auth-burst source IPs. It is not deployed/verified on the live host. There is no automatic monitor-mode enforcement, inline HTTP filtering, package patching, central controller, or upstream DDoS integration.
