"""Crash-recovery helper for the separately verified persistent watchdog."""
from __future__ import annotations

import argparse
import os
import stat
import subprocess
import sys
from pathlib import Path

_MARKER = Path("/etc/serverroamer/.firewall-rollback-armed")


def rollback_if_armed(marker: Path = _MARKER) -> bool:
    if not marker.exists():
        return False
    nft = "/usr/sbin/nft"
    if not Path(nft).is_file():
        raise RuntimeError("nft executable unavailable; rollback marker retained")
    try:
        current = subprocess.run(
            [nft, "list", "table", "inet", "serverroamer"],
            capture_output=True, text=True, timeout=5, check=False, shell=False,
        )
        if current.returncode != 0 and not any(
            message in current.stderr
            for message in (
                "No such file or directory",
                "does not exist",
            )
        ):
            raise RuntimeError(
                "Firewall inspection failed; rollback marker retained"
            )
        if current.returncode == 0:
            if 'comment "Managed by ServerRoamer"' not in current.stdout:
                raise RuntimeError("refusing rollback of unowned nftables table; marker retained")
            removed = subprocess.run(
                [nft, "delete", "table", "inet", "serverroamer"],
                capture_output=True, text=True, timeout=5, check=False, shell=False,
            )
            if removed.returncode != 0:
                raise RuntimeError("owned table rollback failed; marker retained")
            verify = subprocess.run(
                [nft, "list", "table", "inet", "serverroamer"],
                capture_output=True, text=True, timeout=5, check=False, shell=False,
            )
            absent = any(
                text in verify.stderr
                for text in ("No such file or directory", "does not exist")
            )
            if verify.returncode == 0 or not absent:
                raise RuntimeError("owned table rollback could not be verified; marker retained")
    except BaseException:
        raise
    marker.unlink()
    directory_fd = os.open(marker.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return True


def arm_rollback_marker(marker: Path = _MARKER) -> None:
    """Durably arm boot/shutdown recovery before any firewall mutation."""
    marker.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    parent = marker.parent
    parent_info = parent.stat(follow_symlinks=False)
    if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != 0 or parent_info.st_mode & 0o022:
        raise RuntimeError("rollback marker directory must be root-owned and not group/world writable")
    try:
        existing = marker.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None:
        secure_marker = (
            stat.S_ISREG(existing.st_mode)
            and existing.st_uid == 0
            and existing.st_nlink == 1
            and not existing.st_mode & 0o077
        )
        if not secure_marker:
            raise RuntimeError("existing rollback marker is not a secure root-owned regular file")
        return
    descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write("ServerRoamer owned firewall table armed for rollback\n")
            handle.flush()
            os.fsync(handle.fileno())
        directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        marker.unlink(missing_ok=True)
        raise


def disarm_rollback_marker(marker: Path = _MARKER) -> None:
    try:
        marker.unlink()
    except FileNotFoundError:
        return
    directory_fd = os.open(marker.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def validate_nft_ruleset(nft: str, ruleset: str, *, allow_table_declaration: bool = False) -> None:
    """Ask nftables to parse candidate rules without touching netlink state."""
    if not isinstance(ruleset, str) or len(ruleset) > 128_000:
        raise ValueError("nftables candidate ruleset is invalid or too large")
    if nft != "/usr/sbin/nft":
        raise ValueError("nftables executable must use the reviewed absolute path")
    input_rules = ruleset
    if allow_table_declaration:
        if not ruleset.startswith('table inet serverroamer { comment "Managed by ServerRoamer";'):
            raise ValueError("only the marked ServerRoamer table may be parsed as a declaration")
        input_rules = ruleset.replace(
            'table inet serverroamer { comment "Managed by ServerRoamer";',
            'table inet serverroamer_lab { comment "ServerRoamer syntax check only";',
            1,
        )
        input_rules = input_rules.replace("inet serverroamer ", "inet serverroamer_lab ")
    # Element-only updates need the owned table's set declarations during syntax check.
    if not allow_table_declaration:
        lines = [line.strip() for line in ruleset.splitlines() if line.strip()]
        allowed_sets = {
            "management_sources_v4",
            "management_sources_v6",
            "temporary_sources_v4",
            "temporary_sources_v6",
        }
        for line in lines:
            parts = line.split()
            if (
                len(parts) < 7
                or parts[:4] != ["add", "element", "inet", "serverroamer"]
                or parts[4] not in allowed_sets
                or ";" in line
                or line.count("{") != 1
                or line.count("}") != 1
                or not line.endswith("}")
            ):
                raise ValueError("Unsupported existing-table update")
    result = subprocess.run(
        [nft, "--check", "--file", "-"],
        input=input_rules, capture_output=True, text=True, timeout=5,
        check=False, shell=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"nftables ruleset validation failed: {result.stderr.strip()[:500]}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Rollback the owned ServerRoamer table when its durable lease marker is present."
    )
    parser.add_argument("--rollback-if-armed", action="store_true")
    args = parser.parse_args()
    if not args.rollback_if_armed:
        parser.error("--rollback-if-armed is required")
    if os.geteuid() != 0:
        print("rollback watchdog must run as root", file=sys.stderr)
        return 2
    try:
        rolled_back = rollback_if_armed()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"rollback watchdog failed closed: {exc}", file=sys.stderr)
        return 2
    print("ROLLBACK_APPLIED" if rolled_back else "NO_ROLLBACK_NEEDED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
