"""Bounded, read-only inventory of configured web virtual hosts."""
from __future__ import annotations

import glob
import os
import re
import shlex
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

_MAX_FILES = 500
_MAX_FILE_BYTES = 512 * 1024
_MAX_TOTAL_BYTES = 4 * 1024 * 1024
_MAX_DEPTH = 12
_MAX_GLOB_MATCHES = 500
_HOST = re.compile(r"^(?:\*|localhost|(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::\d+)?$")
_CADDY_LISTENER = re.compile(r"^:(?:\d+)?$")
_NGINX_INCLUDE = re.compile(r"^\s*include\s+([^;]+);", re.IGNORECASE)
_APACHE_INCLUDE = re.compile(r"^\s*Include(?:Optional)?\s+(.+?)\s*$", re.IGNORECASE)
_COMMON_SITE_SUBDIRS = {"conf.d", "sites-available", "vhosts.d", "sites"}


@dataclass(frozen=True, slots=True)
class SiteInventory:
    total: int
    by_server: dict[str, int]
    configured_hosts: tuple[str, ...]
    source_files: tuple[str, ...]
    incomplete: bool
    errors: tuple[str, ...]


def _strip_comment(line: str) -> str:
    quote = None
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#":
            return line[:index]
    return line


def _hosts(value: str) -> set[str]:
    result = set()
    for token in value.split():
        candidate = token.strip().strip('"\'')
        if len(candidate) <= 255 and _HOST.fullmatch(candidate):
            result.add(candidate.lower())
    return result


def _safe_files(roots: Iterable[Path]) -> tuple[list[tuple[Path, Path]], list[str]]:
    found: dict[str, tuple[Path, Path]] = {}
    errors: list[str] = []
    expanded_roots: list[Path] = []
    for configured_root in roots:
        normalized = configured_root.absolute()
        if normalized.name == "sites-enabled" and normalized.is_dir():
            expanded_roots.append(normalized.parent)
        else:
            expanded_roots.append(normalized)
    for root in expanded_roots:
        try:
            info = root.lstat()
            if stat.S_ISLNK(info.st_mode):
                errors.append(f"symlink root rejected: {root}")
                continue
            if stat.S_ISREG(info.st_mode):
                found[str(root)] = (root, root.parent)
                continue
            if not stat.S_ISDIR(info.st_mode):
                errors.append(f"unsupported root type: {root}")
                continue
            for current, dirs, filenames in os.walk(root, followlinks=False, onerror=lambda exc: errors.append(f"cannot traverse {exc.filename}: {exc.__class__.__name__}")):
                dirs[:] = sorted(d for d in dirs if d not in _COMMON_SITE_SUBDIRS and not (Path(current) / d).is_symlink())
                for name in sorted(filenames):
                    path = Path(current) / name
                    if path.suffix.lower() not in {".conf", ".cnf"} and name not in {"Caddyfile", "nginx.conf", "apache2.conf", "httpd.conf"} and not ("sites-enabled" in path.parts and not path.suffix):
                        continue
                    try:
                        finfo = path.lstat()
                    except OSError:
                        continue
                    if stat.S_ISREG(finfo.st_mode):
                        found[str(path)] = (path, root)
                    elif stat.S_ISLNK(finfo.st_mode):
                        try:
                            target = path.resolve(strict=True)
                            if root.resolve(strict=True) in target.parents and target.is_file():
                                found[str(path)] = (path, root)
                            else:
                                errors.append(f"symlink config escapes configured root: {path}")
                        except OSError:
                            errors.append(f"dangling or unsafe config symlink: {path}")
                    if len(found) > _MAX_FILES:
                        raise OSError("site inventory exceeds file-count limit")

        except OSError as exc:
            errors.append(f"cannot enumerate {root}: {exc.__class__.__name__}")
    return list(found.values())[:_MAX_FILES], errors


def _read_config(path: Path, allowed_root: Path, remaining_bytes: int) -> str:
    resolved = path.resolve(strict=True)
    root_resolved = allowed_root.resolve(strict=True)
    if resolved != root_resolved and root_resolved not in resolved.parents:
        raise OSError("include escapes configured root")
    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > min(_MAX_FILE_BYTES, remaining_bytes):
            raise OSError("config is non-regular or exceeds size limit")
        data = handle.read(min(_MAX_FILE_BYTES, remaining_bytes) + 1)
    if len(data) > min(_MAX_FILE_BYTES, remaining_bytes):
        raise OSError("config exceeds size limit")
    return data.decode("utf-8", errors="replace")


def inventory_sites(config_roots: Iterable[Path]) -> SiteInventory:
    """Count configured virtual-host blocks; this does not probe DNS/reachability."""
    roots = tuple(config_roots)
    files, errors = _safe_files(roots)
    root_kinds = {str(root): ("nginx" if "nginx" in str(root).lower() else "apache" if "apache" in str(root).lower() else "caddy" if "caddy" in str(root).lower() else "unknown") for root in roots}

    by_server = {"nginx": 0, "apache": 0, "caddy": 0}
    hosts: set[str] = set()
    source_files: set[str] = set()
    total_bytes = 0
    seen: set[str] = set()
    queue = [(path, root, 0) for path, root in files]
    truncated = len(files) >= _MAX_FILES
    while queue and len(seen) < _MAX_FILES and total_bytes < _MAX_TOTAL_BYTES:
        path, root, depth = queue.pop(0)
        key = str(path.absolute())
        if key in seen:
            continue
        seen.add(key)
        try:
            text = _read_config(path, root, _MAX_TOTAL_BYTES - total_bytes)
        except OSError as exc:
            errors.append(f"cannot read {path}: {exc.__class__.__name__}")
            continue
        total_bytes += len(text.encode("utf-8", errors="replace"))
        source_files.add(key)
        name = path.name.lower()
        root_kind = root_kinds.get(str(root), "unknown")
        kind = "nginx" if name == "nginx.conf" or root_kind == "nginx" else "apache" if name in {"apache2.conf", "httpd.conf"} or root_kind == "apache" else "caddy" if path.name == "Caddyfile" or root_kind == "caddy" else "unknown"
        lines = text.splitlines()
        if kind == "unknown":
            joined = "\n".join(lines)
            kind = "nginx" if re.search(r"(?m)^\s*server\s*\{", joined) and re.search(r"(?m)^\s*server_name\s+", joined) else "apache" if re.search(r"(?im)^\s*<VirtualHost\b", joined) else "caddy" if re.search(r"(?m)^\s*[^#\s].*\{\s*$", joined) else "unknown"
        if depth < _MAX_DEPTH:
            for line in lines:
                clean = _strip_comment(line).strip()
                match = _NGINX_INCLUDE.match(clean) if kind == "nginx" else _APACHE_INCLUDE.match(clean) if kind == "apache" else None
                if match:
                    try:
                        include_values = shlex.split(match.group(1))
                    except ValueError:
                        errors.append(f"invalid include syntax: {path}")
                        continue
                    for include_value in include_values:
                        include_path = Path(include_value)
                        pattern = str(include_path if include_path.is_absolute() else path.parent / include_path)
                        matches = sorted(glob.glob(pattern))
                        if len(matches) > _MAX_GLOB_MATCHES:
                            errors.append(f"include expansion limit reached: {path}")
                            truncated = True
                            matches = matches[:_MAX_GLOB_MATCHES]
                        for match_path in matches:
                            child = Path(match_path)
                            if child.is_symlink():
                                try:
                                    target = child.resolve(strict=True)
                                    if root.resolve(strict=True) not in target.parents or not target.is_file():
                                        errors.append(f"unsafe symlink include rejected: {child}")
                                        continue
                                except OSError:
                                    errors.append(f"dangling symlink include rejected: {child}")
                                    continue
                            queue.append((child, root, depth + 1))
                            if len(queue) + len(seen) > _MAX_FILES:
                                truncated = True
        if kind == "nginx":
            in_server = False
            brace_depth = 0
            for raw in lines:
                line = _strip_comment(raw).strip()
                if not in_server and re.match(r"^server\s*\{", line):
                    in_server = True
                    brace_depth = line.count("{") - line.count("}")
                    line = line.split("{", 1)[1]
                if in_server:
                    m = re.search(r"(?:^|;)\s*server_name\s+([^;{}]+);", line, re.IGNORECASE)
                    if m:
                        parsed = _hosts(m.group(1))
                        hosts.update(parsed)
                    if not re.match(r"^server\s*\{", _strip_comment(raw).strip()):
                        brace_depth += line.count("{") - line.count("}")
                    if brace_depth <= 0:
                        by_server["nginx"] += 1
                        in_server = False
            if in_server:
                by_server["nginx"] += 1
        elif kind == "apache":
            in_vhost = False
            vhost_has_host = False
            for raw in lines:
                line = _strip_comment(raw).strip()
                if re.match(r"^<VirtualHost\b", line, re.IGNORECASE):
                    in_vhost, vhost_has_host = True, False
                elif in_vhost:
                    m = re.match(r"^(?:ServerName|ServerAlias)\s+(.+)$", line, re.IGNORECASE)
                    if m:
                        parsed = _hosts(m.group(1))
                        if parsed:
                            hosts.update(parsed)
                            vhost_has_host = True
                    if re.match(r"^</VirtualHost\s*>", line, re.IGNORECASE):
                        if vhost_has_host:
                            by_server["apache"] += 1
                        in_vhost = False
            if in_vhost and vhost_has_host:
                by_server["apache"] += 1
        elif kind == "caddy":
            depth = 0
            in_site = False
            for raw in lines:
                line = _strip_comment(raw).strip()
                if not in_site and line.endswith("{") and not line.startswith(("#", "@", "(", "}")):
                    address = line[:-1].strip()
                    parsed = _hosts(address.replace(",", " "))
                    is_listener_only = bool(_CADDY_LISTENER.fullmatch(address))
                    if parsed or is_listener_only:
                        hosts.update(parsed)
                        in_site = True
                        depth = line.count("{") - line.count("}")
                        continue
                if in_site:
                    depth += line.count("{") - line.count("}")
                    if depth <= 0:
                        by_server["caddy"] += 1
                        in_site = False
            if in_site:
                by_server["caddy"] += 1
    if queue or truncated:
        errors.append("inventory limits reached; result may be incomplete")
    return SiteInventory(total=sum(by_server.values()), by_server=by_server, configured_hosts=tuple(sorted(hosts)), source_files=tuple(sorted(source_files)), incomplete=bool(errors), errors=tuple(errors))
