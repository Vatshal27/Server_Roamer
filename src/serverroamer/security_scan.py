"""Read-only, bounded OS security-update inventory for Debian-family hosts."""
from __future__ import annotations

import json
import os
import platform
import re
import selectors
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, cast

from .models import SecurityEvent

_APT_CHECK = "/usr/lib/update-notifier/apt-check"
_PRO_STATUS = "/usr/bin/ubuntu-security-status"
_PRO_CLI = "/usr/bin/pro"
_MAX_OUTPUT_BYTES = 32_768
_MAX_DURATION_SECONDS = 20.0
_MAX_CAPTURE_CHARS = 4096
_MAX_PIP_AUDIT_PACKAGES = 5000
_MAX_PIP_AUDIT_FINDINGS = 2000
_REQ_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]{0,127})==([A-Za-z0-9][A-Za-z0-9.+!-]{0,127})$")
_SAFE_CHILD_ENV = {"UA_DATA_DIR", "UA_LOG_FILE", "UA_CONFIG_FILE", "PIPAPI_PYTHON_LOCATION", "PIP_DISABLE_PIP_VERSION_CHECK", "PIP_NO_INPUT"}


def _unavailable(distribution: str, message: str, *, reason: str) -> SecurityEvent:
    return SecurityEvent.create(
        source="os_security_updates",
        kind="collector_unavailable",
        severity="warning",
        message=message,
        attributes={"source": "os_security_updates", "distribution": distribution, "reason": reason},
    )


def _run(command: list[str], timeout: float, *, env_overrides: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    """Run a fixed, non-mutating OS inventory command with a bounded result."""
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    if command and command[0] == _PRO_CLI:
        return subprocess.CompletedProcess(command, 127, b"", b"Ubuntu Pro client is root-oriented; ESM is not queried from the unprivileged agent.")
    if command and Path(command[0]).name == "pip-audit":
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    env.update({key: value for key, value in (env_overrides or {}).items() if key in _SAFE_CHILD_ENV})
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        env=env,
    )
    if process.stdout is None or process.stderr is None:
        process.kill()
        process.wait()
        raise OSError("failed to create bounded scanner pipes")
    stdout_stream = cast(Any, process.stdout)
    stderr_stream = cast(Any, process.stderr)
    os.set_blocking(stdout_stream.fileno(), False)
    os.set_blocking(stderr_stream.fileno(), False)
    output = {stdout_stream: bytearray(), stderr_stream: bytearray()}
    total = 0
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(stdout_stream, selectors.EVENT_READ)
        selector.register(stderr_stream, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                process.wait()
                selector.close()
                stdout_stream.close()
                stderr_stream.close()
                raise subprocess.TimeoutExpired(command, timeout)
            for key, _ in selector.select(min(remaining, 0.25)):
                stream = key.fileobj
                if stream not in output:
                    continue
                try:
                    chunk = cast(Any, stream).read1(4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    cast(Any, stream).close()
                    continue
                total += len(chunk)
                if total > _MAX_OUTPUT_BYTES:
                    process.kill()
                    process.wait()
                    stdout_stream.close()
                    stderr_stream.close()
                    raise ValueError("scanner output exceeded byte limit")
                output[stream].extend(chunk)
    return subprocess.CompletedProcess(command, process.wait(), bytes(output[stdout_stream]), bytes(output[stderr_stream]))


def collect_security_update_status(*, timeout_seconds: float = 10.0) -> list[SecurityEvent]:
    """Return trusted distro update counts. This does not identify all CVEs or patch."""
    if not 0.1 <= timeout_seconds <= _MAX_DURATION_SECONDS:
        raise ValueError("timeout_seconds must be from 0.1 through 20")
    release = platform.freedesktop_os_release()
    distro = release.get("ID", "unknown").lower()[:32]
    version = release.get("VERSION_ID", "unknown")[:32]
    if distro not in {"ubuntu", "debian"}:
        return [_unavailable(distro, "OS security update inventory is unsupported on this distribution.", reason="unsupported_distribution")]

    apt_path = Path(_APT_CHECK)
    if not apt_path.is_file():
        return [_unavailable(distro, "APT update-status utility is unavailable.", reason="apt_check_missing")]

    apt_metadata_updated: str | None = None
    try:
        apt_stamp = Path("/var/lib/apt/periodic/update-success-stamp")
        if apt_stamp.exists():
            apt_metadata_updated = str(int(apt_stamp.stat().st_mtime))
    except OSError:
        pass

    try:
        apt_result = _run([_APT_CHECK], timeout_seconds)
    except subprocess.TimeoutExpired:
        return [_unavailable(distro, "APT update inventory timed out.", reason="apt_check_timeout")]
    except (OSError, ValueError, AttributeError, TypeError):
        return [_unavailable(distro, "APT update inventory failed or exceeded bounds.", reason="apt_check_failed")]

    # update-notifier's apt-check contract writes '<updates>;<security>' to stderr.
    if apt_result.returncode != 0 or apt_result.stdout:
        return [_unavailable(distro, "APT update inventory returned an unexpected result.", reason="apt_check_invalid_result")]
    if len(apt_result.stderr) > 4096:
        return [_unavailable(distro, "APT update inventory output exceeded the supported bound.", reason="apt_check_output_too_large")]
    try:
        apt_text = apt_result.stderr.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError:
        return [_unavailable(distro, "APT update inventory output was not ASCII.", reason="apt_check_invalid_encoding")]
    match = re.fullmatch(r"(\d+);(\d+)", apt_text)
    if match is None:
        return [_unavailable(distro, "APT update inventory output could not be parsed.", reason="apt_check_parse_error")]
    available, standard_security = (int(value) for value in match.groups())
    if available > 1_000_000 or standard_security > available:
        return [_unavailable(distro, "APT update inventory returned implausible counts.", reason="apt_check_invalid_counts")]

    esm_updates: int | None = None
    esm_status = "not_applicable"
    if distro == "ubuntu":
        esm_updates, esm_status = _collect_esm(timeout_seconds)

    pending = standard_security > 0 or (esm_updates is not None and esm_updates > 0)
    stale = apt_metadata_updated is None or (int(time.time()) - int(apt_metadata_updated)) > 7 * 86400
    severity = "high" if standard_security else "medium" if (esm_updates or 0) else "info"
    if distro == "ubuntu" and esm_status in {"unavailable", "pro_status_tool_missing"}:
        severity = "warning"
    event = SecurityEvent.create(
        source="os_security_updates",
        kind="security_update_status",
        severity=severity,
        message="Distribution package update status was checked; this is not an application CVE or exploitability verdict.",
        attributes={
            "distribution": distro,
            "distribution_version": version,
            "available_updates": available,
            "available_standard_security_updates": standard_security,
            "pending_esm_apps_updates": esm_updates,
            "esm_status": esm_status,
            "apt_metadata_updated_epoch": apt_metadata_updated,
            "apt_metadata_stale_over_7_days": stale,
            "pending_security_updates": pending,
            "inventory_status": "partial" if esm_status in {"unavailable", "pro_status_tool_missing"} else "complete",
            "interpretation": "distro_update_counts_not_a_complete_cve_inventory",
            "action": "alert_only",
        },
    )
    return [event]


def _collect_esm(timeout_seconds: float) -> tuple[int | None, str]:
    """Use Ubuntu Pro JSON first, then its bounded human-readable fallback."""
    pro_path = Path(_PRO_CLI)
    if not pro_path.is_file():
        return None, "pro_status_tool_missing"
    try:
        pro_result = _run(
            [_PRO_CLI, "security-status", "--format", "json"],
            timeout_seconds,
            env_overrides={
                "UA_DATA_DIR": "/var/lib/ubuntu-advantage",
                "UA_LOG_FILE": "/run/serverroamer/ubuntu-advantage.log",
                "UA_CONFIG_FILE": "/etc/ubuntu-advantage/uaclient.conf",
            },
        )
        pro_data: Any = json.loads(pro_result.stdout.decode("utf-8")) if pro_result.returncode == 0 and not pro_result.stderr else None
        summary = pro_data.get("summary") if isinstance(pro_data, dict) else None
        count = summary.get("num_esm_apps_updates") if isinstance(summary, dict) else None
        if isinstance(count, int) and not isinstance(count, bool) and 0 <= count <= 1_000_000:
            return count, "available"
        return _esm_text_fallback(timeout_seconds)
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError, RecursionError, subprocess.TimeoutExpired):
        try:
            return _esm_text_fallback(timeout_seconds)
        except (OSError, ValueError, UnicodeDecodeError, subprocess.TimeoutExpired):
            return None, "unavailable"


def _esm_text_fallback(timeout_seconds: float) -> tuple[int | None, str]:
    """Use Ubuntu's unprivileged human-readable command if Pro JSON fails."""
    fallback = _run([_PRO_STATUS], timeout_seconds)
    fallback_text = (fallback.stdout + fallback.stderr).decode("utf-8", errors="replace")
    patterns = (
        r"There are\s+(\d+)\s+pending security updates\.",
        r"(\d+)\s+(?:additional\s+)?security updates can be applied with ESM Apps\.?",
        r"There are\s+(\d+)\s+pending security updates with ESM Apps\.?",
    )
    match = next((found for pattern in patterns if (found := re.search(pattern, fallback_text, re.IGNORECASE))), None)
    if fallback.returncode == 0 and match:
        count = int(match.group(1))
        return (count, "available_text_fallback") if 0 <= count <= 1_000_000 else (None, "unavailable")
    return None, "unavailable"


def collect_host_vulnerability_inventory() -> list[SecurityEvent]:
    """Run the installed distro's non-remediating support-status inventory."""
    release = platform.freedesktop_os_release()
    distro = release.get("ID", "unknown").lower()[:32]
    if distro != "ubuntu" or not Path(_PRO_CLI).is_file():
        return [_unavailable(distro, "Ubuntu package support inventory is unavailable on this host.", reason="pro_status_unavailable")]
    try:
        result = _run([_PRO_CLI, "security-status", "--format", "json"], 10.0)
        if result.returncode != 0 or result.stderr:
            return [_unavailable(distro, "Ubuntu support inventory command failed.", reason="pro_status_failed")]
        payload: Any = json.loads(result.stdout.decode("utf-8"))
        summary = payload.get("summary") if isinstance(payload, dict) else None
        if not isinstance(summary, dict):
            return [_unavailable(distro, "Ubuntu support inventory returned malformed data.", reason="pro_status_parse_error")]
        keep = (
            "num_installed_packages", "num_main_packages", "num_universe_packages",
            "num_third_party_packages", "num_unknown_packages", "num_esm_apps_updates",
            "num_esm_infra_updates", "num_standard_security_updates", "reboot_required",
        )
        attributes = {key: summary[key] for key in keep if isinstance(summary.get(key), (int, str)) and not isinstance(summary.get(key), bool)}
        ua = summary.get("ua")
        if isinstance(ua, dict):
            attributes["ubuntu_pro_attached"] = ua.get("attached") if isinstance(ua.get("attached"), bool) else None
        return [SecurityEvent.create(
            source="os_security_updates",
            kind="host_package_support_inventory",
            severity="info",
            message="Ubuntu package support counts collected; this does not identify vulnerabilities in application code or confirm exploitability.",
            attributes=attributes | {"action": "alert_only", "interpretation": "package_support_counts_only"},
        )]
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError, RecursionError, subprocess.TimeoutExpired):
        return [_unavailable(distro, "Ubuntu support inventory could not be completed safely.", reason="pro_status_failed")]


def collect_application_vulnerability_inventory(requirements_path: Path) -> list[SecurityEvent]:
    """Audit a user-supplied Python lock/requirements file; never install/update packages."""
    scanner = shutil.which("pip-audit", path="/usr/local/bin:/usr/bin:/bin") or shutil.which("pip-audit")
    if scanner is None:
        return [_unavailable("python", "Application dependency scanner is not installed.", reason="dependency_scanner_missing")]
    try:
        info = requirements_path.stat()
        if info.st_size > 1_000_000:
            return [_unavailable("python", "Requirements file is unavailable or exceeds the 1 MB scan limit.", reason="requirements_file_invalid")]
        requirements_fd = os.open(requirements_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            requirements_stat = os.fstat(requirements_fd)
            if not stat.S_ISREG(requirements_stat.st_mode) or requirements_stat.st_size > 1_000_000:
                return [_unavailable("python", "Requirements source must be a regular file under 1 MB.", reason="requirements_file_invalid")]
            requirements_bytes = os.read(requirements_fd, 1_000_001)
        finally:
            os.close(requirements_fd)
        if len(requirements_bytes) > 1_000_000:
            return [_unavailable("python", "Requirements file exceeds the 1 MB scan limit.", reason="requirements_file_invalid")]
        decoded_requirements = requirements_bytes.decode("utf-8", errors="strict")
        pinned: list[str] = []
        for line in decoded_requirements.splitlines():
            item = line.strip()
            if not item or item.startswith("#"):
                continue
            match = _REQ_PIN.fullmatch(item)
            if match is None:
                return [_unavailable("python", "Requirements scanner accepts only exact package==version pins (no includes, URLs, options or markers).", reason="requirements_not_fully_pinned")]
            pinned.append(f"{match.group(1)}=={match.group(2)}")
            if len(pinned) > _MAX_PIP_AUDIT_PACKAGES:
                return [_unavailable("python", "Requirements file exceeds the supported package count.", reason="requirements_too_many")]
        if not pinned:
            return [_unavailable("python", "Requirements file contains no exact package pins.", reason="requirements_empty")]
        if scanner.endswith("/pip-audit"):
            pinned.insert(0, f"pip-audit=={_installed_pip_audit_version()}")
            if len(pinned) > _MAX_PIP_AUDIT_PACKAGES:
                return [_unavailable("python", "Scanner plus requirements exceed the supported package count.", reason="requirements_too_many")]
        with tempfile.TemporaryDirectory(prefix="serverroamer-audit-") as temp_dir:
            safe_requirements = Path(temp_dir) / "requirements.txt"
            safe_requirements.write_text("\n".join(pinned) + "\n", encoding="utf-8")
            audit_command = [scanner, "--format", "json", "--no-deps", "--requirement", str(safe_requirements)]
            completed = _run(
                audit_command,
                20.0,
                env_overrides={"PIPAPI_PYTHON_LOCATION": "/usr/bin/python3", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1"},
            )
            return _parse_pip_audit_result(completed, str(scanner), len(pinned) - 1 if scanner.endswith("/pip-audit") else len(pinned))
    except (OSError, ValueError, subprocess.TimeoutExpired, UnicodeDecodeError):
        return [_unavailable("python", "Application dependency inventory failed or timed out.", reason="dependency_scan_failed")]


def _installed_pip_audit_version() -> str:
    try:
        from importlib.metadata import version

        value = version("pip-audit")
    except Exception as exc:
        raise ValueError("unable to identify the installed audit tool version") from exc
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+!-]{0,127}", value):
        raise ValueError("installed audit tool version is malformed")
    return value


def _parse_pip_audit_result(completed: subprocess.CompletedProcess[bytes], scanner: str, expected_count: int) -> list[SecurityEvent]:
    if len(completed.stdout) > _MAX_OUTPUT_BYTES or len(completed.stderr) > _MAX_OUTPUT_BYTES:
        return [_unavailable("python", "Application dependency scanner output exceeded its bounds.", reason="dependency_scan_output_too_large")]
    try:
        payload: Any = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return [_unavailable("python", "Application dependency scanner returned malformed data.", reason="dependency_scan_parse_error")]
    dependencies = payload.get("dependencies") if isinstance(payload, dict) else None
    if not isinstance(dependencies, list) or len(dependencies) > _MAX_PIP_AUDIT_PACKAGES:
        return [_unavailable("python", "Application dependency scanner returned invalid package inventory.", reason="dependency_scan_invalid_inventory")]
    findings: list[SecurityEvent] = []
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            return [_unavailable("python", "Application dependency scanner returned malformed package data.", reason="dependency_scan_invalid_inventory")]
        name, version = dependency.get("name"), dependency.get("version")
        vulnerabilities = dependency.get("vulns", [])
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", name) or not isinstance(version, str) or len(version) > 128 or not isinstance(vulnerabilities, list):
            return [_unavailable("python", "Application dependency scanner returned malformed package data.", reason="dependency_scan_invalid_inventory")]
        for finding in vulnerabilities:
            if len(findings) >= _MAX_PIP_AUDIT_FINDINGS:
                return [_unavailable("python", "Application dependency findings exceed the supported bound.", reason="dependency_findings_too_many")]
            if not isinstance(finding, dict):
                return [_unavailable("python", "Application dependency scanner returned malformed finding data.", reason="dependency_scan_invalid_finding")]
            advisory = finding.get("id")
            fix_versions = finding.get("fix_versions", [])
            if not isinstance(advisory, str) or not re.fullmatch(r"(?:CVE-\d{4}-\d{4,}|GHSA-[0-9a-z-]{4,64})", advisory, re.IGNORECASE) or not isinstance(fix_versions, list) or len(fix_versions) > 32 or any(not isinstance(item, str) or len(item) > 128 for item in fix_versions):
                return [_unavailable("python", "Application dependency scanner returned malformed finding data.", reason="dependency_scan_invalid_finding")]
            findings.append(SecurityEvent.create(
                source="application_dependency_scan",
                kind="application_dependency_vulnerability",
                severity="high",
                message="A Python dependency advisory matched the declared dependency version; review the advisory and upgrade plan.",
                attributes={"package": name, "installed_version": version, "vulnerability_id": advisory, "fix_versions": fix_versions, "action": "alert_only", "not_a_cve_exploitability_verdict": True},
            ))
    if completed.returncode not in (0, 1):
        return [_unavailable("python", "Application dependency scanner could not complete its audit.", reason="dependency_scan_failed")]
    if completed.returncode == 1 and not findings:
        return [_unavailable("python", "Application dependency audit reported failure without validated findings.", reason="dependency_scan_failed")]
    if findings:
        return findings
    return [SecurityEvent.create(
        source="application_dependency_scan",
        kind="application_dependency_scan_complete",
        severity="info",
        message="The selected Python requirements file was audited; no matching advisories were returned by pip-audit.",
        attributes={"dependencies_scanned": expected_count, "scanner": Path(scanner).name, "action": "alert_only"},
    )]
