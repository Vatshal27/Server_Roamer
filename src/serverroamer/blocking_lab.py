from __future__ import annotations

import socket
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

_LAB_TABLE = "serverroamer_lab"
_LAB_MARKER = 'comment "ServerRoamer isolated lab only"'


def build_lab_ruleset() -> str:
    """Return a ruleset that is safe only inside a dedicated network namespace."""
    statements = [
        f'table inet {_LAB_TABLE} {{ {_LAB_MARKER};',
        "set lab_management_v4 { type ipv4_addr; flags interval; size 16; }",
        "set lab_block_v4 { type ipv4_addr; flags timeout; timeout 30s; size 16; }",
        "chain input { type filter hook input priority -10; policy accept;",
        "ip saddr @lab_management_v4 accept",
        "ip saddr @lab_block_v4 drop",
        "}",
        "}",
    ]
    return "\n".join(statements) + "\n"


def build_unshare_command() -> list[str]:
    """Always launch the active test worker only in a new network namespace."""
    return [
        "/usr/bin/unshare", "--user", "--map-root-user", "--net", sys.executable,
        "-m", "serverroamer.blocking_lab", "--worker",
    ]


def _run(
    arguments: Sequence[str], *, input_text: str | None = None, timeout: int = 5,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(arguments), input=input_text, capture_output=True, text=True,
        timeout=timeout, check=False, shell=False,
    )


def _require_lab_table(nft: str) -> bool:
    current = _run([nft, "list", "table", "inet", _LAB_TABLE])
    if current.returncode:
        if "No such file or directory" in current.stderr or "does not exist" in current.stderr:
            return False
        raise RuntimeError("cannot inspect isolated lab table")
    if _LAB_MARKER not in current.stdout:
        raise RuntimeError("refusing to alter an unowned isolated-lab table")
    if "policy accept" not in current.stdout or "@lab_management_v4 accept" not in current.stdout:
        raise RuntimeError("isolated lab table lacks its accept-default/management guards")
    if "ip saddr @lab_block_v4 drop" not in current.stdout:
        raise RuntimeError("isolated lab table lacks the expected source-set drop rule")
    return True


def run_namespace_blocking_smoke(*, timeout_seconds: int = 20) -> str:
    """Exercise timed source drops only inside a new disposable user/network namespace."""
    if not sys.platform.startswith("linux") or not Path("/usr/sbin/nft").is_file():
        raise RuntimeError("Linux and /usr/sbin/nft are required for the isolated smoke test")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 5 <= timeout_seconds <= 90:
        raise ValueError("isolated smoke timeout must be 5..90 seconds")
    import os

    if os.geteuid() == 0:
        raise RuntimeError("Run the isolated lab as an unprivileged user")

    environment = os.environ.copy()

    for namespace in ("user", "net"):
        environment[f"SERVERROAMER_LAB_ORIGINAL_{namespace.upper()}"] = str(
            Path(f"/proc/self/ns/{namespace}").readlink()
        )

    try:
        result = subprocess.run(
            build_unshare_command(), capture_output=True, text=True,
            timeout=timeout_seconds, check=False, shell=False,
            env=environment,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("unable to start isolated nftables namespace worker") from exc
    if result.returncode:
        detail = result.stderr.strip()[-500:]
        raise RuntimeError(f"isolated user/network namespace test failed: {detail or result.returncode}")
    return result.stdout.strip()


def _worker() -> int:
    if len(sys.argv) != 2 or sys.argv[1] != "--worker":
        return 2
    import os

    if os.geteuid() != 0:
        raise RuntimeError("Lab worker requires isolated namespace root")

    mapping = Path("/proc/self/uid_map").read_text().split()

    if len(mapping) != 3 or mapping[0] != "0" or mapping[2] != "1":
        raise RuntimeError("Lab worker requires a restricted UID mapping")

    if int(mapping[1]) == 0:
        raise RuntimeError("Lab worker must not map host root")

    for namespace in ("user", "net"):
        original = os.environ.get(f"SERVERROAMER_LAB_ORIGINAL_{namespace.upper()}")
        current = str(Path(f"/proc/self/ns/{namespace}").readlink())

        if not original or original == current:
            raise RuntimeError(f"Missing or unchanged {namespace} namespace")

    interfaces = socket.if_nameindex()

    if {name for _, name in interfaces} != {"lo"}:
        raise RuntimeError("Lab namespace must contain only loopback")

    nft = "/usr/sbin/nft"
    setup = _run([nft, "-f", "-"], input_text=build_lab_ruleset())
    if setup.returncode:
        raise RuntimeError(f"isolated test table creation failed: {setup.stderr.strip()[:256]}")
    try:
        subprocess.run(
            ["/usr/sbin/ip", "link", "set", "lo", "up"], capture_output=True,
            text=True, timeout=5, check=True, shell=False,
        )
        if not _require_lab_table(nft):
            raise RuntimeError("isolated test table disappeared")
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(4)
        server.settimeout(0.25)
        port = server.getsockname()[1]
        client = socket.create_connection(("127.0.0.1", port), timeout=1)
        client.close()
        connection, _ = server.accept()
        connection.close()
        block = _run(
            [nft, "-f", "-"],
            input_text="add element inet serverroamer_lab lab_block_v4 { 127.0.0.1 timeout 5s }\n",
        )
        if block.returncode:
            raise RuntimeError(f"timed source insertion failed: {block.stderr.strip()[:256]}")
        if not _require_lab_table(nft):
            raise RuntimeError("isolated test table changed unexpectedly")
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(0.35)
        block_started = time.monotonic()
        try:
            client.connect(("127.0.0.1", port))
        except (OSError, TimeoutError):
            blocked = True
        else:
            blocked = False
        finally:
            client.close()
        if not blocked:
            raise RuntimeError("loopback connection passed despite active lab source block")
        if time.monotonic() - block_started > 1:
            raise RuntimeError("source block only took effect after its TTL expired")
        expires = time.monotonic() + 12
        while time.monotonic() < expires:
            current = _run([nft, "list", "set", "inet", _LAB_TABLE, "lab_block_v4"])
            if current.returncode == 0 and "127.0.0.1" not in current.stdout:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("timed block did not expire inside the expected bound")
        client = socket.create_connection(("127.0.0.1", port), timeout=1)
        client.close()
        connection, _ = server.accept()
        connection.close()
        print(
            "PASS: isolated namespace accepted loopback before block, dropped it during a timed source block, "
            "then accepted it after the TTL expired"
        )
        return 0
    finally:
        if _require_lab_table(nft):
            removed = _run([nft, "delete", "table", "inet", _LAB_TABLE])
            if removed.returncode:
                raise RuntimeError("failed to clean up isolated test table")


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--worker":
        return _worker()
    try:
        print(run_namespace_blocking_smoke())
    except RuntimeError as exc:
        print(f"blocking lab unavailable: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
