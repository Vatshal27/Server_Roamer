# Future ServerRoamer: end-to-end protection design

This document describes the intended, fully developed ServerRoamer product. It is a design target, not a claim about the current installation. Check `CURRENT-STATUS.md` for what is implemented and verified today.

## Product goal

ServerRoamer should become a local-first Linux defense layer on every protected server. It should continuously understand the server's exposed services, observe configured host and web signals, identify supported hostile behavior, and take narrowly scoped, time-limited responses that can be audited and rolled back. A later control plane may coordinate multiple independently protected hosts.

It should reduce risk for known, tested attack patterns; it cannot guarantee prevention of every attack or continuous availability. A host agent cannot repair vulnerable application code by itself, inspect encrypted HTTP payloads without a suitable integration, or stop a volumetric flood that saturates the upstream connection before packets reach the server.

## Main components

1. Local ServerRoamer agent
   - Runs on each Linux server as a dedicated unprivileged account for collection and detection.
   - Reads only configured sources: authentication journals/logs, selected web-server logs, listener/socket inventory, service and resource health, package security metadata, and explicitly configured virtual-host files.
   - Records source health and coverage gaps alongside observations. Missing, unreadable, stale, or malformed input must be reported as unavailable/degraded, never interpreted as proof of no attack.
   - Retains minimal, bounded, redacted evidence in a protected local audit store.

2. Normalizer and policy engine
   - Converts source events into bounded, timestamped records with provenance, peer identity confidence, and stable replay fingerprints.
   - Applies deterministic, explainable rules with configurable thresholds, windows, confidence, cooldowns and per-source/global caps.
   - Separates signals from decisions: an alert is evidence for review, a proposal is a candidate action, and an applied response is recorded only after kernel readback confirms it.
   - Treats IP identity cautiously. NAT, proxies, VPNs, shared egress, spoofed forwarding headers and stale logs can implicate innocent users. Trust forwarded client IP data only from configured trusted proxies.

3. Optional local enforcement adapter
   - Runs as a narrowly scoped privileged component separate from the observer. The observer must not receive root or `CAP_NET_ADMIN` merely to collect logs.
   - Accepts only a strict typed request schema (source address, address family, reason, evidence reference, bounded TTL and policy version); it never accepts arbitrary shell commands or nftables text from logs or models.
   - Applies only to a ServerRoamer-owned nftables table/set, with an accept-default chain unless an operator separately approves a port policy. It protects the configured management CIDRs and general allowlist, validates IPv4/IPv6, caps entries and uses atomic changes.
   - Requires explicit enablement, operator approval, a per-run activation gate, clean collection, correlated evidence and a verified persistent rollback guard. If any prerequisite or readback fails, it refuses to act and keeps rollback armed when state is uncertain.
   - Uses bounded TTLs, audit records, rate limits, deduplication and idempotent cleanup. It never converts a scan of listening ports into an implicit command to close those ports.

4. Web/request protection integration
   - Host firewall source blocking is not HTTP inspection. Request-level controls belong in a supported reverse proxy, WAF or application middleware integration with an explicitly trusted client-address chain.
   - Such an integration may apply narrowly scoped rate limits or temporary request/source mitigations for tested patterns, but must preserve request provenance, avoid logging secrets/bodies, and provide dry-run, health check and rollback modes.
   - Virtual-host inventory is configuration visibility, not evidence that DNS, TLS, routes or upstream proxies are reachable or protected. Each layer's coverage must be reported separately.

5. Independent evidence and alerting
   - Local audit chains help detect accidental or unsophisticated edits but do not resist a host administrator who controls the files and process.
   - If stronger evidence integrity is required, send bounded signed/checkpointed records to an independently administered immutable store and verify exact versions, retention and receipts. Alert independently on missing heartbeat, gaps, stalled uploads, policy changes and failed reads.
   - Notifications must have an operator-chosen destination and secret-management mechanism. Do not silently export telemetry or embed credentials in config/source.

6. Future fleet control plane (later phase)
   - Keep each host capable of safe local operation if disconnected. The controller distributes signed/versioned policy, not arbitrary firewall commands.
   - Use mutually authenticated channels, host identity, tenant/fleet isolation, replay protection, key rotation, bounded policy expiry, explicit offline behavior and auditable approvals.
   - Separate controller administration from protected servers and remote evidence administration; a controller compromise must not automatically become unrestricted fleet-wide root access.

## End-to-end event and response flow

1. The agent starts from a reviewed, schema-validated configuration. Monitor mode is read-only with respect to firewall state.
2. Collectors read only configured sources using bounded bytes, time and event counts. Each source reports its freshness, completeness and errors.
3. The normalizer validates fields and timestamps, redacts sensitive values, computes replay-safe fingerprints and attaches source provenance. Raw request bodies, cookies, credentials and query values are not retained.
4. The detector evaluates supported patterns over bounded time windows. It records which evidence, rule, threshold and confidence produced each alert; unsupported attack classes remain explicitly untested.
5. The policy engine produces an alert or dry-run proposal. Before an action, it checks the evidence is current/correlated, collection is healthy, the peer is a valid public source, the address is not protected, budgets and cooldowns allow action, and the chosen mitigation is supported.
6. An operator-approved enforcement request passes to the separate privileged adapter. The adapter confirms the rollback guard is active and boot-enabled, durably arms recovery, applies one atomic owned-table update, and reads back ownership, management exemptions and the timed source entry.
7. The agent records the decision, evidence reference, result, policy version and expiry. It verifies expiry and cleanup. If application or readback is ambiguous, it leaves recovery armed and raises a high-priority alert rather than assuming success.
8. On service stop, shutdown, crash recovery or watchdog invocation, the persistent guard removes only a table carrying the verified ServerRoamer ownership marker, confirms its removal, then clears the durable marker. This lifecycle must be tested on supported systemd versions and in a disposable VM before live use.
9. If remote evidence is configured, the agent uploads only the approved minimal records and independently verifies the receipt. Missing receipts or heartbeat cause alerts outside the host.

## Protection layers and their limits

| Layer | Intended role | Important limit |
|---|---|---|
| Listener and virtual-host inventory | Show configured/bound services and possible exposure | Does not prove public reachability across NAT, namespaces, cloud ACLs, DNS or routing |
| Host log detection | Detect supported authentication, scan and service-abuse patterns | Logs can be missing, delayed, spoofed or incomplete; detection can miss attacks and produce false positives |
| Host nftables | Temporarily block selected source IPs or apply an explicitly approved port policy | Can affect shared NAT/CDN users; does not inspect HTTP content or repair applications |
| Reverse proxy/WAF | Apply request-level filtering/rate controls with trusted client identity | Requires explicit proxy integration and correct trust configuration; can affect legitimate requests |
| OS/dependency inventory | Identify configured package/advisory signals for remediation | Inventory is not proof of exploitability and does not patch by default |
| Provider/CDN edge | Absorb or filter traffic before the host link | Requires provider-side configuration; a host agent cannot recover bandwidth already saturated |
| Fleet controller | Distribute signed policy and fleet-level health | Later work; must not become an unrestricted remote firewall/root control channel |

## Operating modes and rollout gates

- Observe: collect, detect, report coverage and preserve evidence; no firewall mutations.
- Simulate: exercise detectors and adapters against synthetic or replayed evidence in isolated namespaces/containers. Simulation is not live protection.
- Propose: render a bounded action with evidence and rationale; require operator review.
- Enforce in staging: enable a reviewed adapter in a disposable VM, validate allowlists, positive/negative cases, IPv4/IPv6, service stop/reboot rollback, crash, restart, expiry and lockout recovery.
- Limited production: only after staging succeeds, install the guard and adapter through a reviewed deployment, verify installed files/config and active units, make a small explicitly authorized policy change, and monitor rollback/health. Maintain an operator-accessible recovery procedure.
- Fleet: only after single-host operation and recovery are mature; add signed policy/control-plane features separately.

A passing unit or container test is evidence only for the behavior that test exercised. Always distinguish source implementation, installed files/configuration, active runtime behavior and external integration. Never claim universal protection or that attacks are being blocked unless live readback confirms the specific action and host.

## Success measures for a mature release

- Per-collector completeness, freshness, error and data-loss measures.
- Per-detection precision, recall, false-positive rate, time-to-detect and resource cost on a reviewed, representative labeled corpus.
- Per-action evidence, approval, application/readback success, TTL expiry and rollback success.
- Demonstrated management-path survival and operator recovery under failure, shutdown and reboot.
- Measured web/proxy and provider-edge coverage reported separately from host firewall coverage.
- Verified remote evidence receipts and independent missing-heartbeat alerts when remote retention is enabled.
- Supported OS/kernel/systemd matrix, signed/reviewed update process, incident runbooks and independent security review.

No small curated fixture set is a real-world accuracy benchmark. Publish the dataset scope, unsupported cases and confidence limits with any measured results.
