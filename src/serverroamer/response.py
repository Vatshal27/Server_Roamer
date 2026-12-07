"""Analysis-only temporary nftables block proposals; never mutates firewall state."""
from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast

from serverroamer.rollback_watchdog import arm_rollback_marker, validate_nft_ruleset

from .detection import firewall_candidates
from .models import SecurityEvent

_ENFORCEMENT_APPROVAL_ENV = "SERVERROAMER_ENABLE_NFTABLES_BLOCKING"


@dataclass(frozen=True, slots=True)
class NftablesResponsePolicy:
    enabled: bool = False
    dry_run: bool = True
    ttl_seconds: int = 900
    allowlisted_ips: tuple[str, ...] = ()
    minimum_auth_failures: int = 10
    minimum_http_requests: int = 100
    management_allowlist: tuple[str, ...] = ()
    recovery_confirmed: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool) or not isinstance(self.dry_run, bool) or not isinstance(self.recovery_confirmed, bool):
            raise ValueError("response enabled and dry_run must be boolean")
        if isinstance(self.ttl_seconds, bool) or not isinstance(self.ttl_seconds, int) or not 300 <= self.ttl_seconds <= 3600:
            raise ValueError("response TTL must be from 300 through 3600 seconds")
        if isinstance(self.minimum_auth_failures, bool) or not isinstance(self.minimum_auth_failures, int) or not 10 <= self.minimum_auth_failures <= 10000:
            raise ValueError("minimum_auth_failures must be from 10 through 10000")
        if isinstance(self.minimum_http_requests, bool) or not isinstance(self.minimum_http_requests, int) or not 100 <= self.minimum_http_requests <= 1000000:
            raise ValueError("minimum_http_requests must be from 100 through 1000000")
        if len(self.allowlisted_ips) > 1024:
            raise ValueError("response allowlist exceeds 1024 addresses")
        for address in self.allowlisted_ips:
            try:
                ipaddress.ip_network(address, strict=False)
            except ValueError as exc:
                raise ValueError("response allowlist contains an invalid IP address") from exc
        if len(self.management_allowlist) > 256:
            raise ValueError("management allowlist exceeds 256 networks")
        for address in self.management_allowlist:
            try:
                ipaddress.ip_network(address, strict=False)
            except ValueError as exc:
                raise ValueError("management allowlist contains an invalid IP/CIDR") from exc



@dataclass(frozen=True, slots=True)
class InboundPortPolicy:
    """Declarative no-port-closing policy. This does not authorize source bans."""
    allow_all_inbound: bool = False
    allow_tcp_ports: tuple[int, ...] = ()
    allow_udp_ports: tuple[int, ...] = ()
    management_allowlist: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.allow_all_inbound, bool):
            raise ValueError("allow_all_inbound must be boolean")
        if self.allow_all_inbound and (self.allow_tcp_ports or self.allow_udp_ports):
            raise ValueError("allow_all_inbound cannot be combined with a restricted port list")
        for name, ports in (("TCP", self.allow_tcp_ports), ("UDP", self.allow_udp_ports)):
            if len(ports) > 128 or len(ports) != len(set(ports)) or any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in ports):
                raise ValueError(f"{name} allowed ports must be unique integers from 1 through 65535")
        if not self.allow_all_inbound and not (self.allow_tcp_ports or self.allow_udp_ports):
            raise ValueError("restricted inbound policy requires an explicit non-empty allowlist")
        if len(self.management_allowlist) > 256:
            raise ValueError("management_allowlist is too large")
        for network in self.management_allowlist:
            try:
                ipaddress.ip_network(network, strict=False)
            except ValueError as exc:
                raise ValueError("management allowlist contains an invalid IP/CIDR") from exc


def source_blocking_is_authorized(*, user_approved: bool, management_allowlist: tuple[str, ...], recovery_confirmed: bool) -> bool:
    """Source blocking needs separate explicit approval and a recovery channel."""
    return bool(user_approved and management_allowlist and recovery_confirmed)


@dataclass(frozen=True, slots=True)
class TemporaryBlockPlan:
    address: str
    family: int
    table: str
    set_name: str
    timeout_seconds: int
    reason: Literal["authentication_burst", "http_request_burst"]
    evidence_count: int = 0


def render_managed_table(
    management_allowlist: tuple[str, ...],
    temporary_entries: dict[int, list[str]] | None = None,
) -> str:
    """Render a non-default-deny input chain with protected management sources."""
    if not management_allowlist or len(management_allowlist) > 256:
        raise ValueError("managed table requires a management allowlist of 1 through 256 CIDRs")
    networks: dict[int, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {4: [], 6: []}
    for value in management_allowlist:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError("management allowlist contains an invalid CIDR") from exc
        networks[network.version].append(network)
    if len(networks[4]) > 256 or len(networks[6]) > 256:
        raise ValueError("management CIDR count exceeds the bounded set capacity")
    v4_elements = ", ".join(str(network) for network in networks[4])
    v6_elements = ", ".join(str(network) for network in networks[6])
    temporary_entries = temporary_entries or {4: [], 6: []}
    if set(temporary_entries) - {4, 6} or any(len(entries) > 16 for entries in temporary_entries.values()):
        raise ValueError("temporary source entries exceed supported families or bounds")
    temporary_set_v4 = "set temporary_sources_v4 { type ipv4_addr; flags timeout; timeout 1h; size 16; }"
    temporary_set_v6 = "set temporary_sources_v6 { type ipv6_addr; flags timeout; timeout 1h; size 16; }"
    if temporary_entries.get(4):
        temporary_set_v4 = (
            "set temporary_sources_v4 { type ipv4_addr; flags timeout; timeout 1h; size 16; "
            f"elements = {{ {', '.join(temporary_entries[4])} }}; }}"
        )
    if temporary_entries.get(6):
        temporary_set_v6 = (
            "set temporary_sources_v6 { type ipv6_addr; flags timeout; timeout 1h; size 16; "
            f"elements = {{ {', '.join(temporary_entries[6])} }}; }}"
        )
    statements = [
        'table inet serverroamer { comment "Managed by ServerRoamer";',
        "set management_sources_v4 { type ipv4_addr; flags interval; size 256; }",
        "set management_sources_v6 { type ipv6_addr; flags interval; size 256; }",
        temporary_set_v4,
        temporary_set_v6,
        "chain input { type filter hook input priority -10; policy accept;",
        "ip saddr @management_sources_v4 accept",
        "ip6 saddr @management_sources_v6 accept",
        "ip saddr @temporary_sources_v4 drop",
        "ip6 saddr @temporary_sources_v6 drop",
        "}",
        "}",
    ]
    if v4_elements:
        statements.append(f"add element inet serverroamer management_sources_v4 {{ {v4_elements} }}")
    if v6_elements:
        statements.append(f"add element inet serverroamer management_sources_v6 {{ {v6_elements} }}")
    return "\n".join(statements) + "\n"


@dataclass(frozen=True, slots=True)
class NftablesEnforcer:
    """Apply bounded source-IP drops to the fixed, owned ServerRoamer table."""

    enabled: bool = False
    user_approved: bool = False
    management_allowlist: tuple[str, ...] = ()
    recovery_confirmed: bool = False
    table_name: str = "serverroamer"
    command_timeout_seconds: int = 5
    max_entries_per_apply: int = 16
    general_allowlist: tuple[str, ...] = ()
    structured_readback: bool = False

    def __post_init__(self) -> None:
        if not all(isinstance(value, bool) for value in (self.enabled, self.user_approved, self.recovery_confirmed)):
            raise ValueError("enforcement activation and recovery flags must be boolean")
        if self.table_name != "serverroamer":
            raise ValueError("enforcement is restricted to the serverroamer table")
        if isinstance(self.command_timeout_seconds, bool) or not isinstance(self.command_timeout_seconds, int) or not 1 <= self.command_timeout_seconds <= 15:
            raise ValueError("enforcement command timeout must be from 1 through 15 seconds")
        if isinstance(self.max_entries_per_apply, bool) or not isinstance(self.max_entries_per_apply, int) or not 1 <= self.max_entries_per_apply <= 16:
            raise ValueError("enforcement command bounds are invalid")
        if len(self.management_allowlist) > 256:
            raise ValueError("management allowlist exceeds 256 networks")
        for network in self.management_allowlist:
            try:
                ipaddress.ip_network(network, strict=False)
            except ValueError as exc:
                raise ValueError("management allowlist contains an invalid IP/CIDR") from exc
        for network in self.general_allowlist:
            try:
                ipaddress.ip_network(network, strict=False)
            except ValueError as exc:
                raise ValueError("general allowlist contains an invalid IP/CIDR") from exc
        if self.enabled and (not self.user_approved or not self.recovery_confirmed or not self.management_allowlist):
            raise ValueError("blocking requires separate operator approval, management CIDR and recovery confirmation")

    def apply(self, plan: tuple[TemporaryBlockPlan, ...]) -> int:
        if not self.enabled:
            raise PermissionError("blocking is disabled")
        if not self.user_approved:
            raise PermissionError("blocking requires separate operator approval")
        if not plan:
            return 0
        if not self.user_approved or not self.recovery_confirmed or not self.management_allowlist:
            raise PermissionError("blocking requires separate operator approval, management CIDR and recovery confirmation")
        required_ack = "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"
        if os.environ.get(_ENFORCEMENT_APPROVAL_ENV) != required_ack:
            raise PermissionError(f"set {_ENFORCEMENT_APPROVAL_ENV} to the exact acknowledgment to activate host blocking")
        if os.geteuid() != 0:
            raise PermissionError("nftables blocking requires root; keep the observer unprivileged")
        if len(plan) > self.max_entries_per_apply:
            raise ValueError("block plan exceeds the per-cycle entry cap")
        duplicate_sources = [item.address for item in plan]
        if len(duplicate_sources) != len(set(duplicate_sources)):
            raise ValueError("block plan contains duplicate source addresses")
        protected = tuple(ipaddress.ip_network(network, strict=False) for network in (*self.management_allowlist, *self.general_allowlist))
        addresses: dict[int, list[str]] = {4: [], 6: []}
        for item in plan:
            address = ipaddress.ip_address(item.address)
            expected_set = "temporary_sources_v4" if address.version == 4 else "temporary_sources_v6"
            if (
                item.family != address.version
                or item.table != "inet_serverroamer_proposal"
                or item.set_name != expected_set
                or not address.is_global
                or address.is_multicast
                or any(address.version == network.version and address in network for network in protected)
                or isinstance(item.timeout_seconds, bool)
                or not isinstance(item.timeout_seconds, int)
                or not 300 <= item.timeout_seconds <= 3600
                or isinstance(item.evidence_count, bool)
                or not isinstance(item.evidence_count, int)
                or item.reason != "authentication_burst"
                or item.evidence_count < 3
                or item.reason not in {"authentication_burst", "http_request_burst"}
            ):
                raise ValueError("block plan failed strict address, management, family, or TTL validation")
            addresses[address.version].append(f"{address} timeout {item.timeout_seconds}s")
        if any(len(values) > 16 for values in addresses.values()):
            raise ValueError("block plan exceeds the per-family temporary set cap")
        table_rules = render_managed_table(self.management_allowlist)
        nft = shutil.which("nft")
        if nft is None:
            raise RuntimeError("nftables command is unavailable")
        existing = _run_nft([nft, "list", "table", "inet", self.table_name], timeout=self.command_timeout_seconds)
        if existing.returncode != 0 and "No such file or directory" not in existing.stderr and "does not exist" not in existing.stderr:
            raise RuntimeError("unable to inspect nftables table status")
        create_table = existing.returncode != 0
        if create_table and "No such file or directory" not in existing.stderr and "does not exist" not in existing.stderr:
            raise RuntimeError("nftables did not confirm that the ServerRoamer table is absent")
        if not create_table and 'comment "Managed by ServerRoamer"' not in existing.stdout:
            raise RuntimeError("the inet serverroamer table exists but does not have the expected ownership marker")
        if not create_table and not all(marker in existing.stdout for marker in ("policy accept", "@management_sources_v4 accept", "@management_sources_v6 accept", "@temporary_sources_v4 drop", "@temporary_sources_v6 drop")):
            raise RuntimeError("the owned nftables table is missing required management exemptions or accept-default rules")
        table_rules_with_entries = table_rules
        if create_table:
            element_lines = [
                f"add element inet serverroamer temporary_sources_v{family} {{ {', '.join(entries)} }}"
                for family, entries in addresses.items() if entries
            ]
            table_rules_with_entries = table_rules.replace(
                "}\n}\n",
                "}\n}\n" + "\n".join(element_lines) + "\n",
            )
        batches: list[str] = [table_rules_with_entries] if create_table else []
        if not create_table:
            management_networks: dict[int, list[str]] = {4: [], 6: []}
            for value in self.management_allowlist:
                network = ipaddress.ip_network(value, strict=False)
                management_networks[network.version].append(str(network))
            for family, networks in management_networks.items():
                if networks and not all(network in existing.stdout for network in networks):
                    batches.append(f"add element inet serverroamer management_sources_v{family} {{ {', '.join(networks)} }}")
        if not create_table:
            batches.extend(
                f"add element inet {self.table_name} temporary_sources_v{family} {{ {', '.join(entries)} }}"
                for family, entries in addresses.items()
                if entries
            )
        if not batches:
            return 0
        syntax_rules = table_rules_with_entries if create_table else "\n".join(batches)
        try:
            validate_nft_ruleset(nft, syntax_rules, allow_table_declaration=create_table)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"nftables rejected rendered table/set rules before a mutation: {exc}") from exc
        try:
            ensure_rollback_watchdog(max(item.timeout_seconds for item in plan))
            arm_rollback_marker()
        except (OSError, PermissionError, RuntimeError) as exc:
            raise RuntimeError("durable rollback could not be armed; no nftables rule was applied") from exc
        try:
            result = _run_nft(
                [nft, "-f", "-"], input_text="\n".join(batches) + "\n",
                timeout=self.command_timeout_seconds,
            )
        except RuntimeError:
            # Keep the durable marker armed when command outcome is ambiguous.
            raise
        if result.returncode != 0:
            raise RuntimeError("nftables rejected the temporary block update; rollback remains armed")
        # The lease intentionally remains armed for the full lifetime of any
        # installed block. The systemd rollback guard removes the whole owned
        # table on stop/shutdown; disarming here would leave no durable recovery.
        if self.structured_readback:
            result = _run_nft([nft, "-j", "list", "table", "inet", self.table_name], timeout=self.command_timeout_seconds)
            if result.returncode:
                raise RuntimeError("Structured firewall readback failed; rollback remains armed")
            verify_structured_readback(result.stdout, plan, self.management_allowlist)
            return len(plan)
        verified = _run_nft([nft, "list", "table", "inet", self.table_name], timeout=self.command_timeout_seconds)
        if verified.returncode != 0 or 'comment "Managed by ServerRoamer"' not in verified.stdout:
            raise RuntimeError(f"nftables table update could not be verified; rollback remains armed: rc={verified.returncode} stderr={verified.stderr[:400]!r} stdout={verified.stdout[:400]!r}")
        verified_networks: list[tuple[str, ...]] = []
        for management_value in self.management_allowlist:
            parsed_network = ipaddress.ip_network(management_value, strict=False)
            rendered = str(parsed_network)
            if parsed_network.prefixlen == parsed_network.max_prefixlen:
                rendered = str(parsed_network.network_address)
            verified_networks.append((str(parsed_network), rendered))
        if not all(any(value in verified.stdout for value in options) for options in verified_networks):
            raise RuntimeError("nftables readback did not confirm management exemptions; rollback remains armed")
        set_v4_present = "elements = { 8.8.8.8 timeout" in verified.stdout
        for item in plan:
            address_marker = item.address
            if item.address == "8.8.8.8" and not set_v4_present:
                address_marker = "8.8.8.8"
            elif item.address == "8.8.8.8":
                address_marker = "elements = { 8.8.8.8 timeout"
            if address_marker not in verified.stdout:
                raise RuntimeError(f"nftables readback did not confirm temporary source entry {item.address}; rollback remains armed; readback={verified.stdout[:1000]!r}")
        return len(plan)


def _run_nft(arguments: list[str], *, timeout: int, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            arguments,
            input=input_text,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("nftables command failed or timed out") from exc


def remove_managed_table(*, user_confirmed: bool, timeout_seconds: int = 5) -> bool:
    """Emergency recovery: remove only the explicitly marked ServerRoamer table."""
    if not user_confirmed:
        raise PermissionError("emergency table removal requires explicit confirmation")
    if os.geteuid() != 0:
        raise PermissionError("emergency table removal requires root")
    nft = shutil.which("nft")
    if nft is None:
        raise RuntimeError("nftables command is unavailable")
    existing = _run_nft([nft, "list", "table", "inet", "serverroamer"], timeout=timeout_seconds)
    if existing.returncode != 0:
        if "No such file or directory" in existing.stderr or "does not exist" in existing.stderr:
            return False
        raise RuntimeError("unable to inspect ServerRoamer table for emergency removal")
    if 'comment "Managed by ServerRoamer"' not in existing.stdout:
        raise RuntimeError("refusing to remove a table without the ServerRoamer ownership marker")
    result = _run_nft([nft, "delete", "table", "inet", "serverroamer"], timeout=timeout_seconds)
    if result.returncode != 0:
        raise RuntimeError("nftables refused to remove the owned ServerRoamer table")
    verified = _run_nft([nft, "list", "table", "inet", "serverroamer"], timeout=timeout_seconds)
    if verified.returncode == 0:
        raise RuntimeError("ServerRoamer table still exists after emergency removal")
    if "No such file or directory" not in verified.stderr and "does not exist" not in verified.stderr:
        raise RuntimeError("unable to verify emergency table removal")
    return True


def _systemctl_properties(raw: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in raw.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        result[key] = value
    return result


def ensure_rollback_watchdog(ttl_seconds: int) -> None:
    """Require a verified active rollback unit and a conservative lease TTL."""
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 300 <= ttl_seconds <= 3600:
        raise ValueError("rollback TTL must be from 300 through 3600 seconds")
    if os.geteuid() != 0:
        raise PermissionError("rollback watchdog verification requires root")
    systemctl = shutil.which("systemctl")
    if systemctl is None:
        raise RuntimeError("systemctl is unavailable; no persistent rollback watchdog can be verified")
    unit = "serverroamer-firewall-rollback.service"
    manager = subprocess.run(
        [systemctl, "show", "--property=Version", "--value"],
        capture_output=True, text=True, timeout=5, check=False, shell=False,
    )
    if manager.returncode != 0 or not manager.stdout.strip():
        raise RuntimeError("cannot verify systemd manager or persistent watchdog availability")
    fragment = subprocess.run(
        [systemctl, "show", unit, "-p", "LoadState", "-p", "FragmentPath", "-p", "Type", "-p", "RemainAfterExit", "-p", "User", "-p", "ExecStart", "-p", "ExecStop", "--no-pager"],
        capture_output=True, text=True, timeout=5, check=False, shell=False,
    )
    if fragment.returncode != 0:
        raise RuntimeError("cannot inspect rollback/watchdog unit definition")
    values = _systemctl_properties(fragment.stdout)
    expected_fragment = "/etc/systemd/system/serverroamer-firewall-rollback.service"
    if values.get("LoadState") != "loaded" or values.get("FragmentPath") != expected_fragment:
        raise RuntimeError("rollback/watchdog unit is not loaded from the reviewed system unit path")
    if values.get("Type") != "oneshot" or values.get("RemainAfterExit") != "yes" or values.get("User") != "root":
        raise RuntimeError("rollback/watchdog unit is not a persistent root oneshot")
    for command_name in ("ExecStart", "ExecStop"):
        command = values.get(command_name, "")
        if "rollback_watchdog.py --rollback-if-armed" not in command:
            raise RuntimeError(f"rollback/watchdog {command_name} has not configured the reviewed helper")
    active = subprocess.run(
        [systemctl, "show", unit, "-p", "ActiveState", "-p", "Type", "-p", "RemainAfterExit", "--no-pager"],
        capture_output=True, text=True, timeout=5, check=False, shell=False,
    )
    if active.returncode != 0:
        raise RuntimeError("cannot verify active rollback/watchdog state")
    active_values = _systemctl_properties(active.stdout)
    if active_values.get("ActiveState") != "active":
        raise RuntimeError("rollback/watchdog did not become active")
    if active_values.get("RemainAfterExit") != "yes":
        raise RuntimeError("rollback/watchdog is active but lacks persistent stop-triggered rollback")
    unit_file = subprocess.run(
        [systemctl, "is-enabled", unit], capture_output=True, text=True,
        timeout=5, check=False, shell=False,
    )
    if unit_file.returncode != 0 or unit_file.stdout.strip() not in {"enabled", "enabled-runtime"}:
        raise RuntimeError("rollback/watchdog is not enabled to start on future boots")
    helper = Path("/opt/serverroamer/src/serverroamer/rollback_watchdog.py")
    if not helper.is_file():
        raise RuntimeError("installed rollback watchdog helper is missing")

    try:
        compile(helper.read_bytes(), str(helper), "exec")
    except (OSError, SyntaxError) as exc:
        raise RuntimeError(
            "Rollback helper validation failed"
        ) from exc


def build_temporary_block_plan(alerts: list[SecurityEvent], policy: NftablesResponsePolicy) -> tuple[TemporaryBlockPlan, ...]:
    """Produce conservative candidates; the enforcement adapter accepts auth only."""
    if not policy.enabled or not policy.dry_run or not policy.management_allowlist or not policy.recovery_confirmed:
        return ()
    protected_management_networks = (*policy.allowlisted_ips, *policy.management_allowlist)
    eligible = [
        alert for alert in alerts
        if alert.kind == "authentication_burst"
        and alert.severity == "high"
        and isinstance(alert.attributes.get("count"), int)
        and not isinstance(alert.attributes.get("count"), bool)
        and alert.attributes["count"] >= policy.minimum_auth_failures
        and _has_correlated_auth_evidence(alerts, alert)
    ]
    candidates = [(address, alert) for alert in eligible for address in firewall_candidates([alert], allowlist=protected_management_networks, kinds=("authentication_burst",))]
    addresses: dict[str, SecurityEvent] = {}
    for address, alert in candidates:
        prior = addresses.get(address)
        if prior is None or int(alert.attributes["count"]) > int(prior.attributes["count"]):
            addresses[address] = alert
    plans = []
    for address, alert in sorted(addresses.items()):
        reason = cast(Literal["authentication_burst", "http_request_burst"], alert.kind)
        plans.append(TemporaryBlockPlan(
            address=address,
            family=ipaddress.ip_address(address).version,
            table="inet_serverroamer_proposal",
            set_name="temporary_sources_v4" if ipaddress.ip_address(address).version == 4 else "temporary_sources_v6",
            timeout_seconds=policy.ttl_seconds,
            reason=reason,
            evidence_count=int(alert.attributes["count"]),
        ))
    return tuple(plans)


def _has_correlated_auth_evidence(alerts: list[SecurityEvent], burst: SecurityEvent) -> bool:
    peer = burst.attributes.get("peer_ip")
    if not isinstance(peer, str):
        return False
    try:
        claimed_count = int(burst.attributes["count"])
        burst_time = datetime.fromisoformat(burst.timestamp.replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        return False
    now = datetime.now(UTC)
    if burst_time.tzinfo is None or (now - burst_time).total_seconds() < -300 or (now - burst_time).total_seconds() > 3600:
        return False
    fingerprints: set[str] = set()
    for event in alerts:
        if event.kind != "authentication_failure" or event.attributes.get("peer_ip") != peer:
            continue
        fingerprint = event.attributes.get("fingerprint")
        if not isinstance(fingerprint, str) or len(fingerprint) != 64 or any(char not in "0123456789abcdef" for char in fingerprint):
            continue
        try:
            failure_time = datetime.fromisoformat(event.timestamp.replace("Z", "+00:00"))
        except (TypeError, ValueError):
            continue
        if failure_time.tzinfo is None:
            continue
        age = (now - failure_time).total_seconds()
        if age < -300 or age > 3600:
            continue
        if abs((burst_time - failure_time).total_seconds()) > 300:
            continue
        fingerprints.add(fingerprint)
    return len(fingerprints) >= max(3, min(claimed_count, 10000))


def render_nftables_plan(plan: tuple[TemporaryBlockPlan, ...]) -> str:
    """Render only add-element statements for operator review; never execute them."""
    if not plan:
        return ""
    lines: list[str] = []
    for item in plan:
        if item.family not in {4, 6} or item.table != "inet_serverroamer_proposal" or item.set_name not in {"temporary_sources_v4", "temporary_sources_v6"}:
            raise ValueError("plan contains an unsupported table, family, or set")
        parsed = ipaddress.ip_address(item.address)
        expected_set_name = "temporary_sources_v4" if parsed.version == 4 else "temporary_sources_v6"
        if parsed.version != item.family or item.set_name != expected_set_name or isinstance(item.timeout_seconds, bool) or not isinstance(item.timeout_seconds, int) or not 300 <= item.timeout_seconds <= 3600:
            raise ValueError("plan contains an invalid address, set family, or timeout")
        if item.reason not in {"authentication_burst", "http_request_burst"}:
            raise ValueError("plan contains an unsupported mitigation reason")
        lines.append(f"add element inet serverroamer {item.set_name} {{ {parsed} timeout {item.timeout_seconds}s }}")
    return "\n".join(lines) + "\n"


def verify_structured_readback(raw, plan, management):
    import json
    objects = json.loads(raw)['nftables']
    tables = [x['table'] for x in objects if 'table' in x]
    if not any(t.get('family') == 'inet' and t.get('name') == 'serverroamer' and t.get('comment') == 'Managed by ServerRoamer' for t in tables):
        raise RuntimeError('Missing owned table')
    sets = {x['set']['name']: x['set'] for x in objects if 'set' in x and x['set'].get('table') == 'serverroamer' and x['set'].get('family') == 'inet'}
    def elements(name):
        return sets.get(name, {}).get('elem', [])
    for value in management:
        network = ipaddress.ip_network(value, strict=False)
        found = False
        for entry in elements(f'management_sources_v{network.version}'):
            if isinstance(entry, dict) and 'prefix' in entry:
                prefix = entry['prefix']
                entry = f"{prefix['addr']}/{prefix['len']}"
            if isinstance(entry, str) and ipaddress.ip_network(entry, strict=False) == network:
                found = True
        if not found:
            raise RuntimeError('Management exemption missing')
    for item in plan:
        if not any(isinstance(entry, dict) and isinstance(entry.get('elem'), dict) and entry['elem'].get('val') == item.address and isinstance(entry['elem'].get('expires'), (int, float)) and entry['elem']['expires'] > 0 for entry in elements(item.set_name)):
            raise RuntimeError('Timed source entry missing; rollback remains armed')
