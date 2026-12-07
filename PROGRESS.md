# ServerRoamer — Progress

**Status consolidated: 7 December 2026**

This document is the single development history and status report. It merges the earlier current-status, project-update, phase-validation and prevention-update notes with the latest operator-reported Ubuntu results. Earlier limitations are retained as historical context, not presented as current facts. Source implementation, isolated validation, installed services and live production enforcement are distinguished throughout.

## 1. Implementation milestones

### Phase 1 — Local observer and evidence

- Implemented continuous, least-privilege collection of configured authentication/access logs, IPv4/IPv6 socket inventory, selected resources, storage pressure, package updates and optional virtual-host configuration counts.
- Added bounded event processing, configurable burst thresholds, alert cooldowns, configuration validation, diagnostic/status commands and local journal reporting.
- Introduced hash-chained audit storage, sealed archive rotation, retention status and audit verification. Optional S3-compatible Object Lock templates and explicit synchronization/verification commands were added; live remote storage was not configured or verified.
- Established systemd packaging, a dedicated unprivileged account, protected configuration and private state directories. Earlier user-scope installation experiments had reduced visibility; the later system-scope deployment is active.

### Phase 2 — Guarded local response

- Added dry-run proposals for severe authentication bursts and separately configured HTTP volume thresholds.
- Implemented the bounded one-shot response path with explicit approval, acknowledgment, safe source identity, management allowlists, recovery confirmation, TTL, ownership checks and a persistent rollback guard.
- Added a mode-0600 Unix socket connecting the unprivileged monitor to the separate privileged broker. The broker validates peer credentials, request structure, evidence references and protected policy before considering mutation.
- Earlier request digests and submitted fingerprints could not authenticate genuine log provenance. The Phase 4 candidate introduced independent OpenSSH journal evidence checks, persistent SQLite replay reservations, separate privileged action audit and structured nftables readback for the production socket path. The direct CLI and synthetic worker paths have different trust boundaries.
- Namespace and Docker validation exercised timed source drops and recovery inside isolated network namespaces. The Docker worker path does not establish the live systemd broker/journal/watchdog lifecycle.
- The response socket and rollback guard are now installed and enabled on the development host. The observer remains unprivileged. A genuine production SSH enforcement action, reboot recovery and management-path survival have not been demonstrated.

### Phase 3 — Expanded monitoring and audit deduplication

- Added bounded web indicators for XSS, SQL injection, command injection and traversal in configured request targets. Only indicator labels are retained from query values in the extended evidence; original upstream logs may still contain queries.
- Added administrator-approved file content/mode baselines, exact watched process names and an aggregate established-TCP threshold. These are alert-only, not proof of malicious execution or comprehensive prevention.
- Integrated extended signals into monitor cycles and existing state/audit processing. New heuristic signals cannot independently authorize privileged firewall changes.
- Added a separate unique-event audit and historical import, preserving the approved primary rolling retention policy. Deduplication suppresses repeated identities; local chain verification does not replace an independent trust anchor.
- Added optional expanded host inventory service/timer to address the restricted observer's process visibility. Coverage remains partial even when collection reports success.

### Phase 4 — HTTP prevention and hardened gateway

- The initial fixed-loopback HTTP prototype applied exact GET-route, method/body and quota policy. Its paired experiment compared baseline and gateway forwarding for benign policy violations. It was deliberately not a general reverse proxy or WAF.
- The later Nginx gateway supports dynamic request methods, bodies and normal application traffic, TLS, route/host/method/body restrictions, rate and connection limits, and advisory web indicators. Private Unix-socket and mTLS backend configurations were exercised in isolated environments.
- Added managed gateway deployment, telemetry rotation and audit ingestion, optional restricted inventory, independent checkpoint support and an application sandbox configuration.
- Installed a permanent local HTTPS gateway and a dedicated demonstration backend on the Ubuntu host. The distribution Nginx service was masked during initial installation to avoid a second default listener; the dedicated ServerRoamer gateway service runs Nginx.
- Hardened the demonstration backend with application-specific JSON schema checks, duplicate-field rejection, content-type validation and backup/restore on failed health or policy checks. This is not a universal application firewall.

### Phase 5 — AI-assisted evaluation work

- WhiteRabbitNeo was loaded in Google Colab using GPU inference and four-bit quantization, as reported by the operator. The local project does not contain the full model-loading notebook.
- The existing restricted local decision interface accepted only fixed scenario identifiers and returned structured observations. Invalid decisions/timeouts were failures; model-generated commands were not executed.
- The later defensive objective registry covered XSS, SQL injection, command injection, traversal, authentication, access control, network activity, request rate, file integrity, process activity, audit integrity and firewall recovery. Several checks were synthetic or benign policy fixtures.
- Model-assisted selection and defensive fixtures are not an attacker-versus-defender exploit campaign. A model execution interface and measured real exploit outcomes remain absent.

## 2. Validation history

These are historical development results from different revisions/environments. They are not additive totals or a statistical security accuracy benchmark. Validation tools and reports may be maintained locally outside the public release checkout.

| Milestone | Observed result | Scope |
| --- | --- | --- |
| Early broker edits | 12 focused unit tests; Ruff and mypy passed | Source checks and isolated worker behavior |
| Phase 4 preparation candidate | 87 regression tests passed | Preparation environment; production lifecycle not exercised |
| Extended defensive update | 105 regression tests, 3 integration checks, 12 defensive checks passed | Synthetic, local and isolated namespace checks |
| Initial HTTP prevention prototype | 5 focused regression tests; 6 paired HTTP cases | 2 allowed, 4 policy-denied; not exploit prevention |
| Consolidated engineering update | 116 regression tests, 3 integration checks, 12 defensive checks passed | Operator-reported run on Ubuntu |
| Dynamic HTTPS gateway | 10/10 policy cases; quota recovery and backend failure handling checked | Isolated live comparison with benign requests |
| Private mTLS gateway | 4/4 cases passed | Isolated peer/certificate identity tests, not physical two-host deployment |
| Permanent local HTTPS gateway | 5/5 initial live policy cases passed | Installed loopback demonstration |
| Hardened local backend and gateway | 12/12 live policy cases passed | Latest installed local deployment |

The historical dependency/advisory, CloudFormation lint, static analysis and mocked AWS client checks do not prove live provider permissions or deployment readiness. Hosted CI status is not established by these local results.

## 3. Latest verified operational evidence

Source: the operator-provided final-four verification output collected on 7 December 2026 (local time). It supersedes the older observer-only and missing-socket status notes where directly supported. No new source-code or host inspection was performed while consolidating these documents.

### Service and isolation status

All six reported units were active and enabled:

- `serverroamer.service`
- `serverroamer-response.socket`
- `serverroamer-firewall-rollback.service`
- `serverroamer-inventory.timer`
- `serverroamer-gateway.service`
- `serverroamer-local-backend.service`

The local gateway listener was verified as `127.0.0.1:8443`. An ordinary user's attempt to access the backend socket directly was denied. The backend used its own service identity, strict filesystem protection, protected home directories, no new privileges, an empty capability bounding set, Unix-only address families and IP network denial. Its configured limits were 64 MiB memory and eight tasks. This is local isolation, not proof of physical separation or resistance to host root.

### Live HTTP outcomes

| Case | Expected/observed HTTP status |
| --- | --- |
| Health request | 200 |
| Normal JSON request | 200 |
| Normal PATCH request | 200 |
| Missing required field | 400 |
| Wrong field type | 400 |
| Unexpected field | 400 |
| Malformed JSON | 400 |
| Duplicate JSON field | 400 |
| Unsupported content type | 415 |
| Unapproved route | 403 |
| Unapproved method | 405 |
| Excessive body size | 413 |

All 12 matched expectations. The measured mean response time was approximately 2.50 ms in this small loopback sample, not a production latency or overhead benchmark. Three observed gateway-denial categories (route, method, body size) were found in both the original and unique audits. The application-level rejections must not be conflated with gateway denials or prevented exploits.

### Inventory, integrity and resources

- An earlier expanded host inventory inspected 425 process entries and counted 12 established TCP connections; overall coverage remained unverified.
- Historical import processed 20,440 source records; a repeat import added zero duplicate records. Historical snapshot chain consistency was reported, but independent historical anchoring was not verified.
- Latest primary audit: valid, 20,427 records, approximately 10 MB. Latest unique audit: valid, 1,033 records. A local checkpoint was generated; independent storage and verification remain open.
- Five resource samples over 40 seconds showed all three main services active. Observer memory ranged approximately 70–101 MiB, gateway 2.5–3.2 MiB and local backend 9.1–9.4 MiB. This is a short observation, not a sustained-load test.
- File integrity findings remained for `/etc/passwd`, `/etc/group` and the installed CLI. The installed CLI matched the repository, but account/group baseline approval remained pending. The read-only account consistency check returned 2; the group consistency check returned 0. One account and one group addition appeared relative to previous system backups, which are not trusted baselines. No automatic rebaselining occurred.

### Evaluation boundary

- Scope: owned loopback demonstration only.
- Production backend migrated: no.
- Physical two-host isolation verified: no.
- Production SSH enforcement verified: no.
- Reboot observed after setup: no.
- Sustained performance verified: no.
- Real exploits executed: 0; model-generated commands executed: 0.
- Real exploit prevention rate: unknown / not measured.

The subsequent conversation proposed an isolated vulnerable application deployment, but no successful container creation or adversarial run output was supplied. It is therefore not counted as completed.

## 4. Current status checklist

| Requirement | Status |
| --- | --- |
| Core Linux deployment | Completed on development host |
| Expanded process/network inventory | Deployed; coverage partial |
| Historical audit import | Completed |
| Local primary/unique audit verification | Verified |
| Permanent local gateway and telemetry | Deployed; audit ingestion verified |
| Local TLS and Unix-socket backend | Verified in demonstration |
| Application-specific demonstration validation | Verified |
| Local backend sandbox | Verified configuration and ordinary-user socket denial |
| File integrity baseline review | Pending operator review/approval |
| Independent audit checkpoint storage | Pending |
| Production backend and production TLS | Pending real application details and credentials |
| Physical independent-server isolation | Not verified |
| Production SSH enforcement and operational rollback | Not verified |
| Reboot persistence | Not verified |
| Sustained performance and detection quality | Not verified beyond limited samples/fixtures |
| Broader application/host exploit prevention | Partial; application- and threat-specific work remains |
| WhiteRabbitNeo execution integration | Not implemented |
| Real exploit prevention evaluation | Not performed |
| Unique audit long-term growth management | Deferred under existing retention decision |
| ML training, native Windows, fleet control | Deferred or outside current scope |

The next release milestone is operational and security validation against a real, explicitly onboarded application, not another repetition of the same demonstration checks. See [FINAL.md](FINAL.md) for the consolidated acceptance criteria and remaining gates.
