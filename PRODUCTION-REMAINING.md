# ServerRoamer implementation and production-validation checklist

This is a technical checklist, not a current status report. Historical implementation notes below may be stale; use `CURRENT-STATUS.md` for the verified host/source state and remaining work. Preserve technical procedures here; do not duplicate status summaries.

## Highest priority — preserve evidence off-host

- Provision an S3 bucket with versioning and Object Lock COMPLIANCE retention in a separately administered security account. `cfn-lint` validates both CloudFormation templates, but they are not deployed; live AWS checks remain outstanding.
- Attach the scoped workload role from `remote-worm-role-policy.yaml`; do not place static credentials on the monitored host.
- Install the optional extra, configure `remote_worm`, rotate/seal audit segments, and schedule explicit syncs. The existing CLI has explicit sync/verify commands; it does not schedule rotation/upload itself.
- Monitor receipt and sequence/heartbeat from an independent account/service. Alert on late, missing, stalled, or forked checkpoints and denied/changed bucket policy. WORM cannot prove logs were collected if a host administrator stops the process or blocks upload.
- Validate templates and permissions in a non-production AWS account; exercise a real upload, exact-version readback, retention denial/deletion denial, role denial, retries, races, partial-write recovery, and lifecycle behavior. Template lint passed; live AWS deployment and permissions tests have not been performed.
- This host has no configured AWS role/bucket, so live WORM upload/verification remains outstanding. Its accessible Apache config root shows zero virtual-host blocks; Nginx and Caddy roots are absent, so no all-server website count is available from this host.
- `boto3`/`botocore` contract tests now run with Stubber in this environment; they verify modeled requests only, not live Object Lock or conditional-write behavior.
- Keep cloud administrators, cloud root, account recovery, and independent cloud audit logs outside the host administrator trust boundary. No claim can cover compromise of all independent trust authorities.

## Collection quality and integrity

- Replace repeated bounded tail scans with durable per-file/inode offsets, rotation/truncation recovery, bounded replay, and fixtures. Report collection gaps explicitly.
- Authentication/request burst windows are now bounded to 3600 seconds so configured thresholds fit the 24-hour dedup/history policy. Resource and socket collectors emit explicit unavailable events; cycle status counts those failures as degraded rather than silently succeeding.
- On the active Ubuntu host, the operator applied a per-file ACL for `/var/log/auth.log`; the service reports zero source errors. ACL persistence through logrotate has not been exercised. `deploy/README.md` documents a narrow postrotate hook to add to the existing rsyslog rotation block (not a duplicate rotation policy).
- TCP/UDP IPv4/IPv6 listener inventory with address, socket inode, and best-effort process mapping is implemented and unit-tested. Verify it on target namespaces/containers and with restricted /proc permissions before relying on completeness; unprivileged process names/PIDs may remain unknown.
- The systemd unit uses `ProcSubset=all` so `/proc/net` socket collection remains visible, with `ProtectProc=invisible` and read-only `/proc/net`. The unit parses locally; behavior under the host's kernel, systemd and namespace constraints still needs disposable-VM validation.
- Do not enable default-deny enforcement until the operator supplies the required inbound service allowlist and out-of-band recovery access. See `CURRENT-STATUS.md`; detailed nftables implementation and response-safety notes remain in `FIREWALL-ROADMAP.md`.
- Exercise disk-full, permission changes, process crash, malformed/hostile inputs, clock skew, concurrent writers and abrupt power loss on disposable Linux VMs.
- Treat logs as attacker-controlled: minimize collected data, validate schemas and timestamps, cap all fields and memory, and ensure exceptions never print secrets or raw log lines.
- Decide how archive pruning relates to compliance: remote upload must be verified before local retention removes evidence; keep a reconciliation/export path and test retention limits.

## Operations and security review

- Provide packaging/install/upgrade/uninstall and a supported Linux distribution/Python matrix. Test the actual unprivileged systemd service on a disposable VM.
- Added an opt-in installer scaffold (`deploy/install-serverroamer.sh`) that creates the service user, installs source/config and the unit, and deliberately leaves it stopped. It syntax-checks locally but has not been executed because sudo requires an interactive administrator password; the actual install/service startup remains unverified. Installer currently refuses existing install/config paths instead of upgrading them.
- A user-scope unit and no-root installer were exercised on the development host. The initial unit failed with systemd `218/CAPABILITIES`; removing unsupported user-manager sandbox directives allowed it to run. It is active/enabled with local state and audit files, but this mode has reduced procfs/process attribution and no production host privileges. System-scope installer remains blocked on interactive sudo.
- Provide an operator-owned runtime config with explicit writable state/audit paths and read access to intended data sources. The sample config defaults to `/var/lib/serverroamer`; running as an ordinary user without installing/creating that directory fails with `PermissionError`, so success in this development shell is not a deployment smoke test.
- Test the website inventory on representative live Nginx `sites-enabled` symlink setups and production Caddy/Apache configs; this environment has no Nginx or Caddy config tree.
- Added `.github/workflows/ci.yml` for Python 3.11–3.13 unit/static/security/template checks; it is not run by a hosted CI service until this source tree is pushed to a connected GitHub repository. Build out the labeled replay corpus, detection thresholds, performance budgets, and release/signing/update policy.
- Add operator alert delivery and runbooks for integrity failure, missing remote receipt, compromised host, cloud policy change, and recovery. Keep any enforcement/firewall functionality out of scope until separately threat-modeled and approved.
- Before production, obtain independent security review and conduct tabletop/recovery exercises.

## Website / virtual-host inventory

An opt-in read-only `--inventory-sites` feature now counts configured Nginx, Apache, and Caddy virtual-host blocks under explicitly configured `site_inventory.config_roots`; it resolves bounded Nginx/Apache includes and reports configured hostnames. It does not test DNS, TLS, proxy targets, containers, external load balancers, or reachability. Validate parser behavior against representative production configs before relying on the count; incomplete scans exit nonzero and must not be reported as complete.
