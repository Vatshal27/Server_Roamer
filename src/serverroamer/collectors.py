"""Read-only, bounded collectors for Linux logs and procfs."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
from collections import deque
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import AccessLogConfig, Config
from .models import SecurityEvent
from .web_detection import classify_target
from .gateway_events import parse_gateway_line

_AUTH_FAILURE = re.compile(r"(?:failed password|authentication failure|failed publickey)", re.IGNORECASE)
_MAX_PATH_CHARS = 256
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_ERROR_PATH_CHARS = 256
_JOURNALCTL = "/usr/bin/journalctl"
_NGINX_ACCESS_LOG_RE = re.compile(
    r'^(?P<remote>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^]]+)\]\s+"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
)
_NGINX_TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
_SYSLOG_TIMESTAMP = re.compile(r"\b(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\b")
_ISO_SYSLOG_TIMESTAMP = re.compile(r"\b(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")


def _parse_peer(value: str | None) -> str | None:
    if not value:
        return None
    try:
        address = ipaddress.ip_address(value.strip('[]'))
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(address)
    except ValueError:
        return None


def _fingerprint(source: str, raw_line: str) -> str:
    """Stable opaque deduplication identity; never persist raw log lines."""
    return hashlib.sha256(f"{source}\0{raw_line}".encode("utf-8", errors="replace")).hexdigest()


def _tail_lines(path: Path, *, max_bytes: int, max_lines: int, chunk_size: int = 8192) -> list[str]:
    """Read only a bounded tail; handles oversized lines and growing log files."""
    if max_bytes <= 0 or max_lines <= 0 or chunk_size <= 0:
        return []
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_size > 10_000_000_000:
            raise OSError("Configured log path must be a regular file.")
        with os.fdopen(fd, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            end = handle.tell()
            start = max(0, end - max_bytes)
            handle.seek(start)
            remaining = max_bytes
            chunks: deque[bytes] = deque()
            while remaining > 0:
                chunk = handle.read(min(chunk_size, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    if not data:
        return []
    lines = data.decode("utf-8", errors="replace").splitlines()
    if start and lines:
        lines = lines[1:]  # first line may be a partial record
    return lines[-max_lines:]


def _read_proc_table(path: Path, *, max_bytes: int, max_lines: int) -> list[str]:
    """Read a bounded pseudo-file from procfs without seeking (procfs is not seekable)."""
    if max_bytes <= 0 or max_lines <= 0:
        return []
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("Proc table must be a regular pseudo-file")
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise OSError("Proc table exceeds configured byte bound")
    lines = data.decode("ascii", errors="replace").splitlines()
    if len(lines) > max_lines:
        raise OSError("Proc table exceeds configured line bound")
    return lines


def _read_proc_text(path: Path, *, max_bytes: int) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("Proc pseudo-file must be regular")
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise OSError("Proc pseudo-file exceeds configured bound")
    return data.decode("utf-8", errors="replace").strip()[:max_bytes]


def _proc_table_available() -> bool:
    try:
        return stat.S_ISREG(os.stat("/proc/net/tcp").st_mode)
    except OSError:
        return False


def _source_timestamp(line: str, *, now: datetime | None = None) -> tuple[str, bool]:
    """Parse common syslog timestamps; report whether source time was present."""
    now = now or datetime.now(timezone.utc)
    iso_match = _ISO_SYSLOG_TIMESTAMP.search(line)
    if iso_match:
        try:
            parsed = datetime.fromisoformat(iso_match.group("timestamp").replace("Z", "+00:00"))
            parsed = parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
            return parsed.isoformat(), True
        except ValueError:
            pass
    timestamp_match = _SYSLOG_TIMESTAMP.search(line)
    if timestamp_match:
        try:
            month = datetime.strptime(timestamp_match.group("month"), "%b").month
            parsed = datetime.strptime(
                f"{now.year:04d}-{month:02d}-{int(timestamp_match.group('day')):02d} {timestamp_match.group('time')}",
                "%Y-%m-%d %H:%M:%S",
            ).replace(tzinfo=timezone.utc)
            if parsed - now > timedelta(days=1):
                parsed = parsed.replace(year=parsed.year - 1)
            return parsed.isoformat(), True
        except ValueError:
            pass
    return now.isoformat(), False


def _unavailable(path: Path, source: str, exc: OSError) -> SecurityEvent:
    if isinstance(exc, FileNotFoundError):
        reason = "configured log is absent"
    elif isinstance(exc, PermissionError):
        reason = "permission denied"
    else:
        reason = f"read error ({exc.__class__.__name__})"
    return SecurityEvent.create(source=source, kind="collector_unavailable", severity="info", message=f"The {source} collector is unavailable: {reason}.", attributes={"path": str(path)[:_MAX_ERROR_PATH_CHARS]})


def collect_auth_failures(config: Config) -> list[SecurityEvent]:
    if not config.auth_log_enabled:
        return []
    try:
        lines = _tail_lines(config.auth_log_path, max_bytes=_MAX_FILE_BYTES, max_lines=min(10000, config.max_events_per_cycle * 4))
    except OSError as exc:
        return [_unavailable(config.auth_log_path, "auth_log", exc)]

    events = []
    max_events = config.max_events_per_cycle
    for line in lines:
        if not _AUTH_FAILURE.search(line):
            continue
        fingerprint = _fingerprint("auth_log", line)
        peer_match = re.search(r"\b(?:from|rhost=)\s*(\[[0-9a-fA-F:.]{3,64}\]|[0-9a-fA-F:.]{3,64})", line)
        peer = None
        if peer_match:
            try:
                peer = _parse_peer(peer_match.group(1).strip("[]"))
            except ValueError:
                peer = None
        timestamp, has_source_timestamp = _source_timestamp(line)
        source_age = (datetime.now(timezone.utc) - datetime.fromisoformat(timestamp)).total_seconds()
        if has_source_timestamp and (source_age > 86400 or source_age < -300):
            continue
        events.append(SecurityEvent(
            timestamp=timestamp,
            source="auth_log",
            kind="authentication_failure",
            severity="info",
            message="Authentication failure observed in the configured system log.",
            attributes={"peer_ip": peer, "fingerprint": fingerprint},
        ))
        if len(events) >= max_events:
            break
    return events


def _parse_caddy_json_line(line: str) -> tuple[str | None, str, str, int, str] | None:
    try:
        record = json.loads(line)
        request = record.get("request", {})
        if not isinstance(request, dict):
            return None
        remote = request.get("remote_ip")
        method = request.get("method", "")
        path = request.get("uri", "")
        status = record.get("status")
        timestamp = record.get("ts")
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            return None
        if not isinstance(remote, str) or not isinstance(method, str) or not isinstance(path, str):
            return None
        if isinstance(timestamp, (int, float)) and not isinstance(timestamp, bool):
            if not -62135596800 <= timestamp <= 253402300799:
                return None
            stamp = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        elif isinstance(timestamp, str):
            stamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).isoformat()
        else:
            return None
        parsed_stamp = datetime.fromisoformat(stamp)
        if parsed_stamp.tzinfo is None:
            return None
        stamp = parsed_stamp.astimezone(timezone.utc).isoformat()
        return remote, method, path, status, stamp
    except (json.JSONDecodeError, AttributeError, TypeError, ValueError, OSError, OverflowError):
        return None


def collect_access_requests(sources: Iterable[AccessLogConfig], *, max_events: int, include_web_indicators: bool = False) -> list[SecurityEvent]:
    if max_events <= 0:
        return []
    enabled_sources = [source for source in sources if source.enabled]
    if not enabled_sources:
        return []
    # Divide the read budget across configured logs so one noisy source cannot
    # consume the event quota before later sources are considered. Interleave
    # candidates below to keep the output fair when the total quota has a tail.
    source_quota = max(1, (max_events + len(enabled_sources) - 1) // len(enabled_sources))
    max_scan_lines = min(10000, source_quota * 4)
    per_source_events: list[list[SecurityEvent]] = []
    for source in enabled_sources:
        events: list[SecurityEvent] = []
        try:
            lines = _tail_lines(source.path, max_bytes=_MAX_FILE_BYTES, max_lines=max_scan_lines)
        except OSError as exc:
            per_source_events.append([_unavailable(source.path, "access_log", exc)])
            continue
        if source.source_type == "gateway_json_access":
            per_source_events.append([event for line in lines[-source_quota:]
                                      if (event := parse_gateway_line(line)) is not None])
            continue
        for line in lines:
            fingerprint = _fingerprint(source.source_type, line)
            if source.source_type == "caddy_json_access":
                parsed = _parse_caddy_json_line(line)
                if parsed is None:
                    continue
                remote, method, raw_target, status, timestamp = parsed
                path = raw_target.split("?", 1)[0]
            elif source.source_type == "nginx_access":
                match = _NGINX_ACCESS_LOG_RE.match(line)
                if not match:
                    continue
                remote = match.group("remote")
                request_parts = match.group("request").split()
                if len(request_parts) != 3 or not request_parts[2].startswith("HTTP/"):
                    continue
                method, raw_target, _ = request_parts
                path = raw_target.split("?", 1)[0]
                status = int(match.group("status"))
                try:
                    timestamp = datetime.strptime(match.group("timestamp"), _NGINX_TIMESTAMP_FORMAT).astimezone(timezone.utc).isoformat()
                except ValueError:
                    continue
                if (datetime.now(timezone.utc) - datetime.fromisoformat(timestamp)).total_seconds() > 86400 or (datetime.fromisoformat(timestamp) - datetime.now(timezone.utc)).total_seconds() > 300:
                    continue
            else:
                continue
            if remote is None:
                continue
            if source.source_type == "caddy_json_access" and ((datetime.now(timezone.utc) - datetime.fromisoformat(timestamp)).total_seconds() > 86400 or (datetime.fromisoformat(timestamp) - datetime.now(timezone.utc)).total_seconds() > 300):
                continue
            remote_ip = remote
            if source.source_type == "caddy_json_access" and remote.count(":") > 1:
                host, _, port_text = remote.rpartition(":")
                if port_text.isdigit() and host.startswith("[") and host.endswith("]"):
                    remote_ip = host[1:-1]
                elif port_text.isdigit() and _parse_peer(host) is not None:
                    remote_ip = host
            peer = _parse_peer(remote_ip)
            if peer is None or not re.fullmatch(r"[A-Z]{1,12}", method) or not path.startswith("/") or not 100 <= status <= 599:
                continue
            events.append(SecurityEvent(
                timestamp=timestamp,
                source="access_log",
                kind="http_request",
                severity="info",
                message="HTTP request metadata observed from configured access log.",
                attributes={"peer_ip": peer, "method": method[:12], "path": path[:_MAX_PATH_CHARS], "status": status, "fingerprint": fingerprint,
                            **({"web_indicators": classify_target(raw_target)} if include_web_indicators else {})},
            ))
            if len(events) >= source_quota:
                break
        per_source_events.append(events)

    # Round-robin across sources. This emits up to max_events without allowing
    # an early source to monopolize the final slots when quotas are uneven.
    events = []
    for index in range(source_quota):
        for candidates in per_source_events:
            if index < len(candidates):
                events.append(candidates[index])
                if len(events) >= max_events:
                    return events
    return events


def collect_listening_sockets() -> list[SecurityEvent]:
    """Observe TCP/UDP listeners via procfs and map socket inodes to process names."""
    events: list[SecurityEvent] = []
    seen: set[tuple[str, str, int, str]] = set()
    table_specs = (
        (Path("/proc/net/tcp"), "tcp"),
        (Path("/proc/net/tcp6"), "tcp6"),
        (Path("/proc/net/udp"), "udp"),
        (Path("/proc/net/udp6"), "udp6"),
    )
    if not _proc_table_available():
        return [SecurityEvent.create(source="proc_net", kind="collector_unavailable", severity="info", message="Socket inventory is unavailable in this process network namespace.", attributes={"reason": "procfs_unavailable"})]
    inode_owners: dict[str, list[tuple[str, str]]] = {}
    for pid, process_name, inode in _collect_socket_owners():
        inode_owners.setdefault(inode, []).append((pid, process_name))
    failed_tables = 0
    for table, protocol in table_specs:
        try:
            lines = _read_proc_table(table, max_bytes=_MAX_FILE_BYTES, max_lines=10000)
        except OSError as exc:
            failed_tables += 1
            events.append(SecurityEvent.create(source="proc_net", kind="collector_unavailable", severity="info", message="A socket table could not be read.", attributes={"table": table.name, "reason": exc.__class__.__name__}))
            continue
        for line in lines[1:]:
            parsed = _parse_proc_socket_line(line, protocol=protocol)
            if parsed is None:
                continue
            local_address, port, state, inode = parsed
            owners = inode_owners.get(inode, [])
            owner_pid, owner_process = sorted(owners)[0] if owners else (None, None)
            key = (protocol, local_address, port, inode)
            if key in seen:
                continue
            seen.add(key)
            events.append(SecurityEvent.create(source="proc_net", kind="listening_socket_observed", severity="info", message="Transport listening socket observed.", attributes={"protocol": protocol, "local_address": local_address, "port": port, "state": state, "socket_inode": inode, "pid": owner_pid, "process": owner_process}))
            if len(events) >= 10000:
                return events
    if failed_tables == len(table_specs):
        events.append(SecurityEvent.create(source="proc_net", kind="collector_unavailable", severity="info", message="No socket tables were readable in the current network namespace.", attributes={"reason": "all_tables_unavailable"}))
    return events


def _parse_proc_socket_line(line: str, *, protocol: str) -> tuple[str, int, str, str] | None:
    """Parse a single procfs TCP/UDP socket row, returning address, port, state and inode."""
    fields = line.split()
    if len(fields) < 10 or protocol not in {"tcp", "tcp6", "udp", "udp6"}:
        return None
    expected_states = {"tcp": {"0A"}, "tcp6": {"0A"}, "udp": {"07"}, "udp6": {"07"}}
    if fields[3] not in expected_states[protocol]:
        return None
    try:
        address_hex, port_hex = fields[1].rsplit(":", 1)
        port = int(port_hex, 16)
        if not 1 <= port <= 65535 or not fields[9].isdigit():
            return None
        if protocol in {"tcp6", "udp6"}:
            if len(address_hex) != 32:
                return None
            words: list[int] = []
            for index in range(0, 32, 8):
                word32 = int.from_bytes(bytes.fromhex(address_hex[index:index + 8]), "little")
                words.extend((word32 >> 16, word32 & 0xFFFF))
            address = ":".join(f"{word:04x}" for word in words)
        else:
            if len(address_hex) != 8:
                return None
            address = ".".join(str(octet) for octet in reversed(bytes.fromhex(address_hex)))
        normalized = str(ipaddress.ip_address(address))
    except (ValueError, IndexError):
        return None
    return normalized, port, "LISTEN" if protocol.startswith("tcp") else "UNCONN", fields[9]


def _collect_socket_owners() -> list[tuple[str, str, str]]:
    """Return bounded best-effort PID, process name, socket inode tuples."""
    owners: list[tuple[str, str, str]] = []
    try:
        processes = [p for p in Path("/proc").iterdir() if p.name.isdigit()][:2048]
    except OSError:
        return owners
    for process in processes:
        try:
            process_name = _read_proc_text(process / "comm", max_bytes=256)[:128]
        except OSError:
            continue
        try:
            for index, descriptor in enumerate((process / "fd").iterdir()):
                if index >= 512:
                    break
                try:
                    target = os.readlink(descriptor)
                except OSError:
                    continue
                match = re.fullmatch(r"socket:\[(\d+)\]", target)
                if match:
                    owners.append((process.name, process_name, match.group(1)))
        except OSError:
            continue
    return owners

def collect_journald_auth_failures(*, max_events: int) -> tuple[list[SecurityEvent], bool]:
    """Read bounded SSH auth events using journalctl without a shell."""
    if max_events <= 0:
        return [], True
    try:
        result = subprocess.run(
            [_JOURNALCTL, "--no-pager", "--output=json", "--lines", str(min(max_events * 4, 10000)), "--grep", "failed password|authentication failure|failed publickey", "_COMM=sshd"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=False, timeout=3, close_fds=True,
        )
    except (OSError, subprocess.TimeoutExpired):
        return [], False
    if result.returncode != 0 or len(result.stdout) > 4 * 1024 * 1024:
        return [], False
    events: list[SecurityEvent] = []
    lines = result.stdout.splitlines()
    if len(lines) > min(max_events * 4, 10000):
        return [], False
    for raw_line in lines:
        try:
            record = json.loads(raw_line)
            message = record.get("MESSAGE", "")
            timestamp_raw = record.get("__REALTIME_TIMESTAMP")
            if not isinstance(message, str) or not _AUTH_FAILURE.search(message) or not isinstance(timestamp_raw, str) or not timestamp_raw.isdigit():
                continue
            timestamp_value = int(timestamp_raw)
            if timestamp_value > 253402300799999999:
                continue
            stamp = datetime.fromtimestamp(timestamp_value // 1_000_000, timezone.utc).replace(microsecond=timestamp_value % 1_000_000)
            age = (datetime.now(timezone.utc) - stamp).total_seconds()
            if age > 86400 or age < -300:
                continue
            match = re.search(r"\b(?:from|rhost=)\s*(\[[0-9a-fA-F:.]{3,64}\]|[0-9a-fA-F:.]{3,64})", message)
            peer = None
            if match:
                peer = _parse_peer(match.group(1).strip("[]"))
            fingerprint = hashlib.sha256((timestamp_raw + "\0" + message).encode("utf-8", errors="replace")).hexdigest()
            events.append(SecurityEvent(timestamp=stamp.isoformat(), source="journald", kind="authentication_failure", severity="info", message="Authentication failure observed in system journal.", attributes={"peer_ip": peer, "fingerprint": fingerprint}))
            if len(events) >= max_events:
                break
        except (json.JSONDecodeError, TypeError, ValueError, OverflowError):
            continue
    return events, True


def collect_system_resources() -> list[SecurityEvent]:
    """Read bounded procfs gauges and make unavailable sources explicit."""
    events: list[SecurityEvent] = []
    try:
        load_fd = os.open("/proc/loadavg", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(load_fd, encoding="ascii") as handle:
            load_text = handle.read(256).strip()
        load_parts = load_text.split()
        if len(load_parts) < 3:
            raise ValueError("invalid loadavg")
        loads = [float(value) for value in load_parts[:3]]
        if any(not 0 <= value <= 1_000_000 for value in loads):
            raise ValueError("invalid load average")
        events.append(SecurityEvent.create(source="procfs", kind="host_load_observed", severity="info", message="Host load averages observed.", attributes={"load_1m": loads[0], "load_5m": loads[1], "load_15m": loads[2]}))
    except (OSError, UnicodeDecodeError, ValueError):
        events.append(SecurityEvent.create(source="procfs", kind="collector_unavailable", severity="warning", message="Load-average source is unavailable.", attributes={"source": "proc_loadavg"}))
    try:
        values: dict[str, int] = {}
        meminfo_fd = os.open("/proc/meminfo", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(meminfo_fd, encoding="ascii") as handle:
            for index, line in enumerate(handle):
                if index >= 4096:
                    break
                key, separator, value = line.partition(":")
                if not separator or key not in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
                    continue
                parts = value.strip().split()
                if not parts or not parts[0].isdigit():
                    continue
                values[key] = min(int(parts[0]), 2**63 - 1)
                if len(values) == 4:
                    break
        if "MemTotal" in values and "MemAvailable" in values and values["MemAvailable"] <= values["MemTotal"]:
            events.append(SecurityEvent.create(source="procfs", kind="host_memory_observed", severity="info", message="Host memory gauges observed.", attributes={"memory_total_kib": values["MemTotal"], "memory_available_kib": values["MemAvailable"], "swap_total_kib": values.get("SwapTotal", 0), "swap_free_kib": values.get("SwapFree", 0)}))
        else:
            raise ValueError("required memory gauges are missing")
    except (OSError, UnicodeDecodeError, ValueError):
        events.append(SecurityEvent.create(source="procfs", kind="collector_unavailable", severity="warning", message="Memory information source is unavailable.", attributes={"source": "proc_meminfo"}))
    return events


def collect_host_identity() -> dict[str, str | None]:
    try:
        hostname = socket.gethostname()[:255]
    except OSError:
        hostname = None
    return {"hostname": hostname, "platform": os.uname().sysname if hasattr(os, "uname") else None}
