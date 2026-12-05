# Deployment helpers

- `systemd/serverroamer.service`: system-level unit template, intended to run as the dedicated `serverroamer` user.
- `systemd/serverroamer-security-scan.service` and `.timer`: independent daily read-only package security-update inventory in the system journal; it does not install packages or scan application CVEs.
- `install-serverroamer.sh`: opt-in privileged installer. It creates the account, config and unit; it intentionally leaves the unit disabled/stopped.
- `systemd/serverroamer.user.service` and `install-user-service.sh`: reduced-visibility per-user alternative. This is not equivalent to system-level monitoring.

For Ubuntu's rsyslog `/var/log/auth.log`, the system service needs read access. Avoid adding it to the broad `adm` group. Put `setfacl` in `postrotate` to restore the ACL on the new active log after logrotate's `create`; the command acts on the newly created file:

```conf
    postrotate
        /usr/bin/setfacl -m u:serverroamer:r /var/log/auth.log
    endscript
```

Do not add a second rotation stanza: the rsyslog package already owns this file. Merge this hook into the existing `/etc/logrotate.d/rsyslog` block. A local disposable `logrotate -f` fixture validated that the `postrotate` hook grants access on the new file; it did not exercise the host's actual rsyslog rotation. Check that rotated archives remain inaccessible to the service user after real rotation. If journald is selected instead, configure the minimal journal-read access explicitly and review the security impact; the default service account has no broad journal membership.

The running host's ACL currently grants `serverroamer` read access to `/var/log/auth.log`. It has not been verified across an actual rotation. `sudo logrotate -d /etc/logrotate.conf` checks the configuration in debug mode without rotating; verify ACL and service health after the scheduled rotation. Do not force global logrotate during normal service operations. Do not suppress `setfacl` errors: the rsyslog postrotate hook must fail visibly if permission restoration fails.

`response` config sets proposal-only thresholds and TTL. It does not switch the daemon to enforcement mode or grant systemd capabilities. Normal updates preserve host-specific runtime config and retain the active audit. `--enable-rolling-audit` requires typing the exact acknowledgment `ENABLE ROLLING AUDIT`; it sets a 10 MB cap and accepts permanent loss of older active records while maintaining a discontinuity warning. It does not automatically remove sealed archives. The updater's audit-integrity verification and selected-cap safeguards still apply; stop if any check fails.

A near-cap preflight abort applies under the current retention guard. A configured rolling policy is separately refused before any install mutation. On an abort, stop and inspect the exact preflight message. Never bypass the guard, copy files manually, or change runtime retention as an updater workaround. Use the read-only report only when the updater requests it:

```sh
sudo sh deploy/audit-retention-status.sh
```

This reports the active audit verification/usage and local sealed archive sequence/name/size. It cannot confirm remote WORM receipts. Since a sealed archive cap now refuses rotation instead of deleting older evidence, compare every local archive against independently verified remote receipts before choosing a larger `--retain-audit-archives` value. Paste only the command output (no credentials). Then rerun the updater only after the cap decision is explicit; it still aborts if the active audit itself remains >=90% full.
