"""Validated configuration for collection, reporting, and disabled-by-default policies."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .firewall import InboundFirewallPolicy


class ConfigError(ValueError):
    """Raised when configuration is invalid or unsafe for this prototype."""


@dataclass(frozen=True, slots=True)
class SecurityScanConfig:
    enabled: bool = False
    interval_hours: int = 24
    max_packages: int = 5000


@dataclass(frozen=True, slots=True)
class AuthFailureConfig:
    count: int = 10
    window_seconds: int = 60


@dataclass(frozen=True, slots=True)
class AccessLogConfig:
    source_type: str
    path: Path
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class SiteInventoryConfig:
    enabled: bool = False
    config_roots: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class ResponseConfig:
    enabled: bool = False
    minimum_auth_failures: int = 10
    minimum_http_requests: int = 100
    ttl_seconds: int = 900
    management_allowlist: tuple[str, ...] = ()
    recovery_confirmed: bool = False
    enforcement_enabled: bool = False
    enforcement_approved: bool = False


@dataclass(frozen=True, slots=True)
class ExtendedMonitorConfig:
    web_indicators: bool = False
    files: tuple[tuple[str, str, int], ...] = ()
    process_names: tuple[str, ...] = ()
    tcp_connection_limit: int = 0
    host_snapshot: bool = False


@dataclass(frozen=True, slots=True)
class Config:
    mode: str = "alert_only"
    inventory_ports_enabled: bool = True
    interval_seconds: int = 10
    max_events_per_cycle: int = 500
    max_audit_bytes: int = 2_000_000
    audit_retention_policy: str = "sealed_archive_cap"
    audit_retention_acknowledge_data_loss: bool = False
    auth_log_path: Path = Path("/var/log/auth.log")
    auth_log_enabled: bool = True
    journald_enabled: bool = False
    remote_worm_enabled: bool = False
    remote_worm_bucket: str | None = None
    remote_worm_region: str | None = None
    remote_worm_provider: str = "s3"
    remote_worm_endpoint_url: str | None = None
    remote_worm_prefix: str = "serverroamer"
    remote_worm_retention_days: int = 3650
    remote_worm_access_key_env: str | None = None
    remote_worm_secret_key_env: str | None = None
    site_inventory_enabled: bool = False
    site_inventory_roots: tuple[Path, ...] = ()
    firewall_enabled: bool = False
    firewall_allow_tcp_ports: tuple[int, ...] = ()
    firewall_allow_udp_ports: tuple[int, ...] = ()
    allow_all_inbound: bool = False
    security_scan_enabled: bool = False
    security_scan_interval_hours: int = 24
    security_scan_max_packages: int = 5000
    dependency_requirements: Path | None = None
    response: ResponseConfig = ResponseConfig()
    auth_failures: AuthFailureConfig = AuthFailureConfig()
    access_logs: tuple[AccessLogConfig, ...] = ()
    request_burst: AuthFailureConfig = AuthFailureConfig(count=120, window_seconds=60)
    new_listening_ports_enabled: bool = True
    allowlisted_ips: tuple[str, ...] = ()
    alert_cooldown_seconds: int = 300
    state_path: Path = Path("~/.local/state/serverroamer/state.json").expanduser()
    audit_path: Path = Path("~/.local/state/serverroamer/audit.jsonl").expanduser()
    extended_monitor: ExtendedMonitorConfig = ExtendedMonitorConfig()


def _positive_int(value: Any, name: str, *, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise ConfigError(f"{name} must be an integer from 1 through {maximum}.")
    return value


def _boolean(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{name} must be true or false.")
    return value


def load_config(path: Path) -> Config:
    try:
        config_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            config_stat = os.fstat(config_fd)
            if not stat.S_ISREG(config_stat.st_mode):
                raise ConfigError("Configuration must be a regular file.")
            config_bytes = os.read(config_fd, 1_000_001)
        finally:
            os.close(config_fd)
        if len(config_bytes) > 1_000_000:
            raise ConfigError("Configuration file exceeds the 1,000,000-byte limit.")
        raw = json.loads(config_bytes.decode("utf-8"))
    except ConfigError:
        raise
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ConfigError(f"Unable to load configuration ({exc.__class__.__name__}).") from exc
    if not isinstance(raw, dict):
        raise ConfigError("Configuration root must be a JSON object.")
    allowed_top_level = {"schema_version", "mode", "interval_seconds", "max_events_per_cycle", "max_audit_bytes", "audit_retention_policy", "audit_retention_acknowledge_data_loss", "alert_cooldown_seconds", "log_sources", "thresholds", "allowlisted_ips", "state_path", "audit_path", "collectors", "remote_worm", "remote_worm_provider", "site_inventory", "firewall", "inventory", "security_scan", "response", "extended_monitor"}
    unknown_top_level = set(raw) - allowed_top_level
    if unknown_top_level:
        raise ConfigError(f"Unknown configuration key(s): {', '.join(sorted(str(key) for key in unknown_top_level))}.")
    schema_version = raw.get("schema_version", 1)
    if isinstance(schema_version, bool) or not isinstance(schema_version, int) or schema_version != 1:
        raise ConfigError("Unsupported configuration schema_version; expected 1.")

    mode = raw.get("mode", "alert_only")
    if not isinstance(mode, str) or mode != "alert_only":
        raise ConfigError("This prototype supports alert_only mode and its explicitly gated one-shot response path only.")
    response_raw = raw.get("response", {})
    response_allowed_keys = {"enabled", "minimum_auth_failures", "minimum_http_requests", "ttl_seconds", "management_allowlist", "recovery_confirmed", "enforcement_enabled", "enforcement_approved"}
    if not isinstance(response_raw, dict) or set(response_raw) - response_allowed_keys:
        raise ConfigError("response contains unsupported settings.")
    response_management = response_raw.get("management_allowlist", [])
    if not isinstance(response_management, list) or len(response_management) > 256 or any(not isinstance(value, str) for value in response_management):
        raise ConfigError("response.management_allowlist must be a list of at most 256 IP/CIDR strings.")
    for value in response_management:
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ConfigError("response.management_allowlist contains an invalid IP/CIDR.") from exc
    response_config = ResponseConfig(
        enabled=_boolean(response_raw.get("enabled", False), "response.enabled"),
        minimum_auth_failures=_positive_int(response_raw.get("minimum_auth_failures", 10), "response.minimum_auth_failures", maximum=10000),
        minimum_http_requests=_positive_int(response_raw.get("minimum_http_requests", 100), "response.minimum_http_requests", maximum=1_000_000),
        ttl_seconds=_positive_int(response_raw.get("ttl_seconds", 900), "response.ttl_seconds", maximum=3600),
        management_allowlist=tuple(response_management),
        recovery_confirmed=_boolean(response_raw.get("recovery_confirmed", False), "response.recovery_confirmed"),
        enforcement_enabled=_boolean(response_raw.get("enforcement_enabled", False), "response.enforcement_enabled"),
        enforcement_approved=_boolean(response_raw.get("enforcement_approved", False), "response.enforcement_approved"),
    )
    if response_config.minimum_auth_failures < 10:
        raise ConfigError("response.minimum_auth_failures must be from 10 through 10000.")
    if response_config.minimum_http_requests < 100:
        raise ConfigError("response.minimum_http_requests must be from 100 through 1000000.")
    if response_config.ttl_seconds < 300:
        raise ConfigError("response.ttl_seconds must be from 300 through 3600.")
    if response_config.enabled and (not response_config.management_allowlist or not response_config.recovery_confirmed):
        raise ConfigError("response.enabled requires an explicit management_allowlist and recovery_confirmed=true.")
    if response_config.enforcement_approved and not response_config.enforcement_enabled:
        raise ConfigError("response.enforcement_approved requires enforcement_enabled=true.")
    if response_config.enforcement_enabled and not response_config.enforcement_approved:
        raise ConfigError("response.enforcement_enabled requires enforcement_approved=true.")
    if response_config.enforcement_enabled or response_config.enforcement_approved:
        if not response_config.enabled or not response_config.management_allowlist or not response_config.recovery_confirmed:
            raise ConfigError("enforcement requires response.enabled, a management allowlist, and recovery confirmation.")


    audit_retention_policy = raw.get("audit_retention_policy", "sealed_archive_cap")
    if not isinstance(audit_retention_policy, str) or audit_retention_policy not in {"sealed_archive_cap", "rolling_delete_oldest"}:
        raise ConfigError("audit_retention_policy must be sealed_archive_cap or rolling_delete_oldest.")
    if audit_retention_policy == "rolling_delete_oldest":
        if "audit_retention_acknowledge_data_loss" not in raw:
            raise ConfigError("Rolling audit deletion requires audit_retention_acknowledge_data_loss=true.")
        explicit_ack = _boolean(raw["audit_retention_acknowledge_data_loss"], "audit_retention_acknowledge_data_loss")
        if not explicit_ack:
            raise ConfigError("Rolling audit deletion requires audit_retention_acknowledge_data_loss=true.")
    else:
        explicit_ack = _boolean(raw.get("audit_retention_acknowledge_data_loss", False), "audit_retention_acknowledge_data_loss")

    sources = raw.get("log_sources", [])
    if not isinstance(sources, list):
        raise ConfigError("log_sources must be a list.")
    if any(not isinstance(item, dict) for item in sources):
        raise ConfigError("Each log_sources entry must be an object.")
    if len(sources) > 64:
        raise ConfigError("log_sources may contain at most 64 entries.")
    allowed_source_keys = {"type", "path", "enabled"}
    if any(set(item) - allowed_source_keys for item in sources):
        raise ConfigError("A log_sources entry contains an unknown key.")
    source_types = [item.get("type") for item in sources]
    if any(not isinstance(source_type, str) for source_type in source_types):
        raise ConfigError("Every log_sources entry must have a string type.")
    unsupported = set(source_types) - {"auth_log", "nginx_access", "caddy_json_access", "gateway_json_access"}
    if unsupported:
        raise ConfigError(f"Unsupported log source type(s): {', '.join(sorted(str(item) for item in unsupported))}.")
    if sum(source_type == "auth_log" for source_type in source_types) > 1:
        raise ConfigError("Configure the auth log source at most once.")
    source_paths = [item.get("path") for item in sources if item.get("type") in {"nginx_access", "caddy_json_access", "gateway_json_access"}]
    if any(not isinstance(source_path, str) or not source_path for source_path in source_paths):
        raise ConfigError("Every access log source requires a non-empty string path.")
    if len(source_paths) != len(set(source_paths)):
        raise ConfigError("Access log source paths must be unique to avoid duplicate events.")
    if "auth_log" in source_types:
        auth_path = next(item.get("path", "/var/log/auth.log") for item in sources if item.get("type") == "auth_log")
        if not isinstance(auth_path, str) or not auth_path:
            raise ConfigError("log_sources.auth_log.path must be a non-empty string.")

    auth: dict[str, Any] = next((item for item in sources if item.get("type") == "auth_log"), {})
    thresholds = raw.get("thresholds", {})
    if not isinstance(thresholds, dict):
        raise ConfigError("thresholds must be an object.")
    allowed_thresholds = {"auth_failures", "requests_per_ip", "new_listening_ports"}
    if set(thresholds) - allowed_thresholds:
        raise ConfigError("thresholds contains an unknown key.")
    collectors = raw.get("collectors", {})
    if not isinstance(collectors, dict) or set(collectors) - {"journald_auth"}:
        raise ConfigError("collectors must contain only supported collector settings.")
    journald_config = collectors.get("journald_auth", {})
    if not isinstance(journald_config, dict) or set(journald_config) - {"enabled"}:
        raise ConfigError("collectors.journald_auth must contain only enabled.")
    remote = raw.get("remote_worm", {})
    if not isinstance(remote, dict) or set(remote) - {"enabled", "bucket", "region", "prefix", "retention_days", "access_key_env", "secret_key_env"}:
        raise ConfigError("remote_worm contains unsupported settings.")
    remote_enabled = _boolean(remote.get("enabled", False), "remote_worm.enabled")
    bucket, region = remote.get("bucket"), remote.get("region")
    prefix = remote.get("prefix", "serverroamer")
    access_key_env = remote.get("access_key_env")
    secret_key_env = remote.get("secret_key_env")
    if remote_enabled and (not isinstance(bucket, str) or not bucket or not isinstance(region, str) or not region):
        raise ConfigError("Enabled remote_worm requires bucket and region; credentials must come from the AWS role/provider chain.")
    if not isinstance(bucket, str):
        bucket = ""
    if not isinstance(region, str):
        region = ""
    if remote_enabled and (len(bucket) < 3 or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*[a-z0-9]", bucket) or ".." in bucket or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", bucket)):
        raise ConfigError("remote_worm.bucket must be a valid S3-style bucket name.")
    remote_provider = raw.get("remote_worm_provider", {})
    if not isinstance(remote_provider, dict) or set(remote_provider) - {"provider", "endpoint_url"}:
        raise ConfigError("remote_worm_provider contains unsupported settings.")
    provider_name = remote_provider.get("provider", "s3")
    endpoint_url = remote_provider.get("endpoint_url")
    if not isinstance(provider_name, str) or provider_name not in {"s3", "s3_compatible"}:
        raise ConfigError("remote_worm_provider.provider must be s3 or s3_compatible.")
    if remote_enabled:
        region_pattern = r"[A-Za-z0-9][A-Za-z0-9-]{0,63}" if provider_name == "s3_compatible" else r"[a-z]{2}(?:-gov)?-[a-z]+-\d+"
        if not re.fullmatch(region_pattern, region):
            raise ConfigError("remote_worm.region is invalid for the selected object-storage provider.")
    if not isinstance(prefix, str) or not prefix or len(prefix) > 255 or prefix.startswith("/") or ".." in prefix.split("/") or "{" in prefix or "}" in prefix:
        raise ConfigError("remote_worm.prefix must be a safe object-key prefix.")

    for env_name, env_value in (("remote_worm.access_key_env", access_key_env), ("remote_worm.secret_key_env", secret_key_env)):
        if env_value is not None and (not isinstance(env_value, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", env_value)):
            raise ConfigError(f"{env_name} must be an uppercase environment variable name.")
    if bool(access_key_env) != bool(secret_key_env):
        raise ConfigError("remote_worm.access_key_env and secret_key_env must be set together.")

    if provider_name == "s3_compatible":
        if not remote_enabled:
            raise ConfigError("remote_worm_provider s3_compatible is only meaningful when remote_worm.enabled is true.")
        if not isinstance(endpoint_url, str) or not endpoint_url.startswith("https://") or len(endpoint_url) > 2048:
            raise ConfigError("S3-compatible WORM endpoints must use an explicit HTTPS endpoint_url.")
        from urllib.parse import urlsplit
        endpoint_parts = urlsplit(endpoint_url)
        if not endpoint_parts.hostname or endpoint_parts.username or endpoint_parts.password or endpoint_parts.query or endpoint_parts.fragment:
            raise ConfigError("S3-compatible endpoint_url must be HTTPS with a hostname and no user info, query, or fragment.")
    elif endpoint_url is not None:
        raise ConfigError("endpoint_url is only valid for an explicitly selected s3_compatible provider.")
    inventory = raw.get("site_inventory", {})
    if not isinstance(inventory, dict) or set(inventory) - {"enabled", "config_roots"}:
        raise ConfigError("site_inventory contains unsupported settings.")
    inventory_enabled = _boolean(inventory.get("enabled", False), "site_inventory.enabled")
    inventory_roots = inventory.get("config_roots", [])
    if not isinstance(inventory_roots, list) or len(inventory_roots) > 32 or any(not isinstance(item, str) or not item.startswith("/") or len(item) > 512 or any(part == ".." for part in Path(item).parts) for item in inventory_roots):
        raise ConfigError("site_inventory.config_roots must be at most 32 absolute path strings.")
    if len(inventory_roots) != len(set(inventory_roots)):
        raise ConfigError("site_inventory.config_roots must be unique.")
    firewall = raw.get("firewall", {})
    if not isinstance(firewall, dict) or set(firewall) - {"enabled", "allow_all_inbound", "allow_tcp_ports", "allow_udp_ports"}:
        raise ConfigError("firewall contains unsupported settings.")
    firewall_enabled = _boolean(firewall.get("enabled", False), "firewall.enabled")
    allow_all_inbound = _boolean(firewall.get("allow_all_inbound", False), "firewall.allow_all_inbound")
    tcp_ports = firewall.get("allow_tcp_ports", [])
    udp_ports = firewall.get("allow_udp_ports", [])
    for name, ports in (("firewall.allow_tcp_ports", tcp_ports), ("firewall.allow_udp_ports", udp_ports)):
        if not isinstance(ports, list) or len(ports) > 128 or any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in ports):
            raise ConfigError(f"{name} must be a list of at most 128 integer ports from 1 through 65535.")
        if len(ports) != len(set(ports)):
            raise ConfigError(f"{name} must not contain duplicate ports.")
    if allow_all_inbound and (tcp_ports or udp_ports):
        raise ConfigError("firewall.allow_all_inbound cannot be combined with restricted port lists.")
    try:
        InboundFirewallPolicy(enabled=firewall_enabled, allow_tcp_ports=tuple(tcp_ports), allow_udp_ports=tuple(udp_ports))
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    inventory_config = raw.get("inventory", {})
    if not isinstance(inventory_config, dict) or set(inventory_config) - {"ports_enabled"}:
        raise ConfigError("inventory contains unsupported settings.")
    inventory_ports_enabled = _boolean(inventory_config.get("ports_enabled", True), "inventory.ports_enabled")
    security_scan: dict[str, Any] = raw.get("security_scan", {})
    if not isinstance(security_scan, dict) or set(security_scan) - {"enabled", "interval_hours", "max_packages", "dependency_requirements"}:
        raise ConfigError("security_scan contains unsupported settings.")
    security_scan_enabled = _boolean(security_scan.get("enabled", False), "security_scan.enabled")
    security_scan_interval_hours = _positive_int(security_scan.get("interval_hours", 24), "security_scan.interval_hours", maximum=168)
    security_scan_max_packages = _positive_int(security_scan.get("max_packages", 5000), "security_scan.max_packages", maximum=20000)
    dependency_requirements_value = security_scan.get("dependency_requirements")
    if dependency_requirements_value is not None and (not isinstance(dependency_requirements_value, str) or len(dependency_requirements_value) > 4096):
        raise ConfigError("security_scan.dependency_requirements must be a path string.")
    dependency_requirements = Path(dependency_requirements_value).expanduser() if dependency_requirements_value else None
    auth_threshold = thresholds.get("auth_failures", {})
    if not isinstance(auth_threshold, dict):
        raise ConfigError("thresholds.auth_failures must be an object.")
    if set(auth_threshold) - {"count", "window_seconds"}:
        raise ConfigError("thresholds.auth_failures contains an unknown key.")
    allowlisted = raw.get("allowlisted_ips", [])
    if not isinstance(allowlisted, list) or not all(isinstance(item, str) for item in allowlisted):
        raise ConfigError("allowlisted_ips must be a list of strings.")
    if len(allowlisted) > 1024:
        raise ConfigError("allowlisted_ips may contain at most 1024 entries.")
    if response_config.enabled:
        try:
            configured_allowlist_networks = tuple(ipaddress.ip_network(value, strict=False) for value in allowlisted)
        except ValueError as exc:
            raise ConfigError("allowlisted_ips contains an invalid IP/CIDR.") from exc
        for management_value in response_config.management_allowlist:
            management_network = ipaddress.ip_network(management_value, strict=False)
            for protected in configured_allowlist_networks:
                if management_network.version == protected.version and management_network.overlaps(protected):
                    raise ConfigError("response.management_allowlist overlaps a general allowlisted_ips network; keep management protection explicit.")
    for address in allowlisted:
        try:
            ipaddress.ip_address(address)
        except ValueError as exc:
            raise ConfigError("Invalid allowlisted IP address.") from exc
    request_threshold = thresholds.get("requests_per_ip", {})
    if not isinstance(request_threshold, dict):
        raise ConfigError("thresholds.requests_per_ip must be an object.")
    if set(request_threshold) - {"count", "window_seconds"}:
        raise ConfigError("thresholds.requests_per_ip contains an unknown key.")
    listener_threshold = thresholds.get("new_listening_ports", {})
    if not isinstance(listener_threshold, dict):
        raise ConfigError("thresholds.new_listening_ports must be an object.")
    if set(listener_threshold) - {"enabled"}:
        raise ConfigError("thresholds.new_listening_ports contains an unknown key.")
    auth_window_seconds = _positive_int(auth_threshold.get("window_seconds", 60), "thresholds.auth_failures.window_seconds", maximum=3600)
    request_window_seconds = _positive_int(request_threshold.get("window_seconds", 60), "thresholds.requests_per_ip.window_seconds", maximum=3600)
    auth_log_enabled = _boolean(auth.get("enabled", True), "log_sources.auth_log.enabled")
    access_logs = tuple(
        AccessLogConfig(
            source_type=item["type"],
            path=Path(item.get("path", "")).expanduser(),
            enabled=_boolean(item.get("enabled", True), f"log_sources[{index}].enabled"),
        )
        for index, item in enumerate(sources)
        if item.get("type") in {"nginx_access", "caddy_json_access", "gateway_json_access"}
    )

    extended = raw.get("extended_monitor", {})
    if not isinstance(extended, dict) or set(extended) - {"web_indicators", "files", "process_names", "tcp_connection_limit", "host_snapshot"}:
        raise ConfigError("extended_monitor contains unsupported settings.")
    files = extended.get("files", [])
    if not isinstance(files, list) or len(files) > 32:
        raise ConfigError("extended_monitor.files must be a list of at most 32 policies.")
    policies = []
    for item in files:
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "mode"}:
            raise ConfigError("File policy requires path, sha256 and mode.")
        path, digest, mode_value = item["path"], item["sha256"], item["mode"]
        if not isinstance(path, str) or not 1 <= len(path) <= 1024 or not Path(path).is_absolute() or any(ord(c) < 32 or ord(c) == 127 for c in path) or ".." in Path(path).parts:
            raise ConfigError("File policy requires an absolute bounded path.")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ConfigError("File policy requires a lowercase SHA-256 digest.")
        if not isinstance(mode_value, str) or not re.fullmatch(r"[0-7]{4}", mode_value):
            raise ConfigError("File mode must be a four-digit octal string.")
        policies.append((path, digest, int(mode_value, 8)))
    if len({p[0] for p in policies}) != len(policies):
        raise ConfigError("Duplicate file policy.")
    names = extended.get("process_names", [])
    if not isinstance(names, list) or len(names) > 32 or any(not isinstance(n, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", n) for n in names):
        raise ConfigError("Invalid watched process names.")
    limit = extended.get("tcp_connection_limit", 0)
    if type(limit) is not int or not 0 <= limit <= 10000:
        raise ConfigError("Invalid TCP connection limit.")
    extended_config = ExtendedMonitorConfig(
        web_indicators=_boolean(extended.get("web_indicators", False), "extended_monitor.web_indicators"),
        files=tuple(policies), process_names=tuple(names), tcp_connection_limit=limit,
        host_snapshot=_boolean(extended.get("host_snapshot",False), "extended_monitor.host_snapshot"),
    )
    return Config(
        extended_monitor=extended_config,
        mode=mode,
        interval_seconds=_positive_int(raw.get("interval_seconds", 10), "interval_seconds", maximum=3600),
        max_events_per_cycle=_positive_int(raw.get("max_events_per_cycle", 500), "max_events_per_cycle", maximum=10000),
        max_audit_bytes=_positive_int(raw.get("max_audit_bytes", 2_000_000), "max_audit_bytes", maximum=100_000_000),
        auth_log_path=Path(auth.get("path", "/var/log/auth.log")).expanduser(),
        auth_log_enabled=auth_log_enabled,
        journald_enabled=_boolean(journald_config.get("enabled", False), "collectors.journald_auth.enabled"),
        remote_worm_enabled=remote_enabled,
        remote_worm_bucket=bucket,
        remote_worm_region=region,
        remote_worm_provider=provider_name,
        remote_worm_endpoint_url=endpoint_url,
        remote_worm_prefix=prefix,
        remote_worm_retention_days=_positive_int(remote.get("retention_days", 3650), "remote_worm.retention_days", maximum=36500),
        remote_worm_access_key_env=access_key_env,
        remote_worm_secret_key_env=secret_key_env,
        site_inventory_enabled=inventory_enabled,
        site_inventory_roots=tuple(Path(item) for item in inventory_roots),
        firewall_enabled=firewall_enabled,
        firewall_allow_tcp_ports=tuple(tcp_ports),
        firewall_allow_udp_ports=tuple(udp_ports),
        allow_all_inbound=allow_all_inbound,
        security_scan_enabled=security_scan_enabled,
        security_scan_interval_hours=security_scan_interval_hours,
        security_scan_max_packages=security_scan_max_packages,
        dependency_requirements=dependency_requirements,
        response=response_config,
        inventory_ports_enabled=inventory_ports_enabled,
        auth_failures=AuthFailureConfig(
            count=_positive_int(auth_threshold.get("count", 10), "thresholds.auth_failures.count", maximum=100000),
            window_seconds=auth_window_seconds,
        ),
        access_logs=access_logs,
        request_burst=AuthFailureConfig(
            count=_positive_int(request_threshold.get("count", 120), "thresholds.requests_per_ip.count", maximum=1000000),
            window_seconds=request_window_seconds,
        ),
        new_listening_ports_enabled=_boolean(listener_threshold.get("enabled", True), "thresholds.new_listening_ports.enabled"),
        allowlisted_ips=tuple(allowlisted),
        audit_retention_policy=audit_retention_policy,
        audit_retention_acknowledge_data_loss=bool(explicit_ack),
        alert_cooldown_seconds=_positive_int(raw.get("alert_cooldown_seconds", 300), "alert_cooldown_seconds", maximum=86400),
        state_path=Path(raw.get("state_path", "~/.local/state/serverroamer/state.json")).expanduser(),
        audit_path=Path(raw.get("audit_path", "~/.local/state/serverroamer/audit.jsonl")).expanduser(),
    )
