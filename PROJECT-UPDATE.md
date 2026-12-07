# ServerRoamer project-side defensive monitoring update

This patch is based on the uploaded `ServerRoamer-latest.tar.gz` with both subsequent defensive-validation patches applied. It is an additive alert-only extension, not a replacement for the existing SSH response broker, ML, audit retention, rollback guard, or systemd services.

## One-command validation (after extraction)

From the repository root, as your normal user:

```sh
sh scripts/run_extended_validation.sh
```

Uses `.venv/bin/python` by default; set `SERVERROAMER_PYTHON` to another interpreter if needed. The script runs all regression tests and the 12 registered defensive checks, plus one benign HTTP request to an owned loopback fixture. It writes `lab-results/adversarial_report.json`. Exit 0 requires all registered checks and additional checks to pass; exit 1 indicates failure/error; exit 2 indicates a required check could not be run or the caller is root. The namespace firewall test needs Linux, nftables, iproute2, and working unprivileged user/network namespaces. No production installation, model execution, network scan, or exploitation is performed.

The included `deploy/adversarial-lab/campaign.json` preserves the uploaded WhiteRabbitNeo campaign objective list, model label and scope. Its free-text assessment was intentionally excluded. The runner can also accept the original campaign with `--campaign`; it accepts only the complete fixed objective registry and never executes the assessment. The model label is metadata, not an attestation of model activity.

## Monitoring configuration

Existing configs remain valid. All new features default to disabled. The following is an illustrative **local lab** config fragment, not a recommended production threshold or a complete config:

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

Enable an existing Nginx or Caddy log source separately to use the web indicators. `files` accepts at most 32 administrator-approved objects, each with an absolute `path`, lowercase 64-character `sha256`, and four-digit octal `mode` such as `0600`. Use explicitly reviewed file baselines, not automatically trusted current files. Files are limited to 1 MiB each; final-component symlinks are rejected and file identity is checked before/after reading. Choose trusted directory paths; this is not protection from a compromised local administrator or malicious filesystem.

`process_names` accepts at most 32 exact Linux `comm` names (1–15 ASCII letters, digits, underscore, dot or hyphen). This is a watched-name observation, not command-line analysis or malware identification. Reads at most 4,096 visible process entries. `tcp_connection_limit` is an integer 0–10,000; zero disables it. It counts established TCP sockets in visible IPv4/IPv6 proc tables and produces an alert at the configured count, not per-client rate or scan detection.

The normal monitor evaluates enabled checks each cycle, writes emitted alerts to the existing audits, and persists separate cooldown identities in the existing state file. The broker is invoked before new alerts are appended; the new alerts cannot authorize a firewall change. Existing response flags and audit retention are unchanged. The `extended_monitor` result is a separate coverage/status report; check it even when the original collector status is `ok`. No new privileges are granted. Service sandbox visibility may limit files and processes; inaccessible resources are reported where observable. Hidden resources cannot be reliably counted. Review polling interval versus the existing detection windows before deploying, and never change thresholds just to pass a test.

## Coverage and limitations

- HTTP indicators are bounded, heuristic labels for XSS, SQL injection, command injection and traversal in logged request targets. The collector retains only labels from the query, not raw query values. Existing original server logs may contain queries. One alert per category per cycle; not a complete WAF, not browser/database/request-body inspection, no automatic web blocking.
- File content/mode mismatch, watched process name and aggregate TCP threshold monitoring are integrated and alert-only. They do not prove application access control, prevent privilege escalation, or establish malicious process execution. Polling may miss transient events. File baseline digests must be explicitly provided. Existing audits are reused and retain their pre-existing integrity/retention limitations.
- The 12 objective rows describe limited defensive checks, not successful exploitation or prevention. Several are synthetic fixtures. Additional benign HTTP collection is live, but is not an attack. Firewall recovery uses the pre-existing disposable namespace lab and may be unavailable in restricted environments.
- No autonomous attacker, model-generated command execution, application exploit campaign or production deployment is included. WhiteRabbitNeo can remain loaded or review the resulting evidence later; it is not connected to the runner for execution.
- Full production integration tests, real telemetry coverage and resource overhead validation on the target Ubuntu host, an approved isolated adversarial evaluation and final release documentation remain open. ML remains disabled unless separately configured by the operator.
