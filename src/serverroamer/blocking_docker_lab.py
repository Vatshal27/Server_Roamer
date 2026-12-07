"""Disposable Docker nftables blocking demonstration; never targets host networking."""
from __future__ import annotations

import ipaddress
import json
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

from .automatic_response import MAX_REQUEST_BYTES, _request_payload, apply_request_in_privileged_worker
from .blocking_lab import _LAB_TABLE, _require_lab_table, _run, build_lab_ruleset
from .collectors import collect_auth_failures
from .config import AuthFailureConfig, Config, ResponseConfig
from .detection import detect_auth_bursts
from .models import SecurityEvent
from .response import (
    NftablesEnforcer,
    NftablesResponsePolicy,
    TemporaryBlockPlan,
    build_temporary_block_plan,
)

_DOCKERFILE = Path("deploy/blocking-lab/Dockerfile")


def build_synthetic_auth_attack_plan(
    log_path: Path,
    *,
    attempts: int,
    peer: str = "8.8.8.8",
) -> tuple[list[SecurityEvent], list[SecurityEvent], tuple[TemporaryBlockPlan, ...]]:
    """Write synthetic auth failures and run the production collector/detector/planner."""
    if isinstance(attempts, bool) or not isinstance(attempts, int) or not 0 <= attempts <= 100:
        raise ValueError("synthetic attempt count must be from 0 through 100")
    address = ipaddress.ip_address(peer)
    if not address.is_global:
        raise ValueError("synthetic attack peer must be a public unicast IP")
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    lines = [
        f"{stamp} lab sshd[42]: Failed password for invalid user test from {address} port {22000 + index} ssh2"
        for index in range(attempts)
    ]
    log_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    config = Config(
        auth_log_path=log_path, auth_log_enabled=True,
        auth_failures=AuthFailureConfig(count=10, window_seconds=60),
        response=ResponseConfig(
            enabled=True, minimum_auth_failures=10, minimum_http_requests=100,
            ttl_seconds=300, management_allowlist=("192.0.2.1/32",), recovery_confirmed=True,
        ),
    )
    evidence = collect_auth_failures(config)
    alerts, _ = detect_auth_bursts(evidence, config)
    policy = NftablesResponsePolicy(
        enabled=True, dry_run=True, minimum_auth_failures=10,
        management_allowlist=("192.0.2.1/32",), recovery_confirmed=True,
    )
    plan = build_temporary_block_plan([*evidence, *alerts], policy)
    return evidence, alerts, plan


def build_docker_run_command(image_tag: str) -> list[str]:
    """Return a tightly constrained, network-isolated container invocation."""
    if not image_tag.startswith("serverroamer-blocking-lab:") or len(image_tag) > 100:
        raise ValueError("Docker lab image tag must use the serverroamer-blocking-lab namespace")
    raise ValueError("Docker run arguments require a verified immutable image ID")


def build_docker_run_argv(image_id: str) -> list[str]:
    if not image_id.startswith("sha256:") or len(image_id) != 71:
        raise ValueError("Docker lab runner requires an immutable sha256 image ID")
    return [
        "docker", "run", "--rm", "--network=none", "--read-only",
        "--cap-drop=ALL", "--cap-add=NET_ADMIN",
        "--security-opt=no-new-privileges", "--pids-limit=32",
        "--memory=256m", "--cpus=1", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
        "--entrypoint", "/usr/local/bin/python", image_id,
        "-m", "serverroamer.blocking_docker_lab", "--in-container",
    ]


def run_docker_blocking_smoke(*, timeout_seconds: int = 240) -> str:
    """Build and remove disposable Docker image; exercise auth broker/adapter in its netns."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError("the Docker nftables lab currently requires Linux")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 60 <= timeout_seconds <= 600:
        raise ValueError("Docker lab timeout must be 60..600 seconds")
    docker = shutil.which("docker")
    if docker is None:
        raise RuntimeError("Docker CLI is unavailable")
    root = Path(__file__).resolve().parents[2]
    dockerfile = root / _DOCKERFILE
    if not dockerfile.is_file():
        raise RuntimeError("reviewed Docker lab Dockerfile is missing")
    image_tag = f"serverroamer-blocking-lab:{secrets.token_hex(8)}"
    built_image_id = ""
    with tempfile.NamedTemporaryFile(prefix="serverroamer-lab-image-", delete=False) as image_id_file:
        image_id_path = Path(image_id_file.name)
    try:
        build = subprocess.run(
            [
                docker, "build", "--pull", "--iidfile", str(image_id_path),
                "--label", "org.serverroamer.lab=true", "-f", str(dockerfile),
                "-t", image_tag, str(root),
            ],
            capture_output=True, text=True, timeout=timeout_seconds, check=False, shell=False,
        )
        built_image_id = image_id_path.read_text(encoding="ascii").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("disposable blocking-lab image build failed or timed out") from exc
    finally:
        image_id_path.unlink(missing_ok=True)
    if build.returncode:
        detail = (build.stderr or build.stdout).strip()[-1200:]
        if built_image_id.startswith("sha256:") and len(built_image_id) == 71:
            _remove_owned_image(docker, built_image_id)
        raise RuntimeError(f"disposable blocking-lab image build failed: {detail or build.returncode}")
    if not built_image_id.startswith("sha256:") or len(built_image_id) != 71:
        raise RuntimeError("Docker build did not return the expected immutable image ID")
    try:
        result = subprocess.run(
            [docker, *build_docker_run_argv(built_image_id)[1:]],
            capture_output=True, text=True, timeout=min(timeout_seconds, 240), check=False, shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        output = getattr(exc, "stdout", None) or getattr(exc, "output", None) or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        detail = str(output).strip()[-1200:]
        raise RuntimeError(
            f"disposable Docker blocking-lab container failed or timed out: {detail or exc}"
        ) from exc
    finally:
        _remove_owned_image(docker, built_image_id)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[-1200:]
        raise RuntimeError(f"disposable Docker blocking lab failed: {detail or result.returncode}")
    return result.stdout.strip()


def _remove_owned_image(docker: str, image_id: str) -> None:
    if not image_id.startswith("sha256:") or len(image_id) != 71:
        raise RuntimeError("refusing to clean up an invalid Docker image ID")
    try:
        info = subprocess.run(
            [docker, "image", "inspect", "--format", "{{.Id}} {{json .Config.Labels}}", image_id],
            capture_output=True, text=True, timeout=10, check=False, shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("cannot verify ownership of disposable image for cleanup") from exc
    if info.returncode != 0:
        return
    labels = info.stdout
    owned = "\"org.serverroamer.lab\":\"true\"" in labels
    exact_id = labels.startswith(image_id + " ")
    if not owned or not exact_id:
        raise RuntimeError("refusing to remove a Docker image without the expected unique ID and lab ownership label")
    removed = subprocess.run(
        [docker, "image", "rm", "--force", image_id],
        capture_output=True, text=True, timeout=30, check=False, shell=False,
    )
    if removed.returncode != 0:
        raise RuntimeError("could not remove the exact disposable blocking-lab image")
    still_exists = subprocess.run(
        [docker, "image", "inspect", image_id],
        capture_output=True, text=True, timeout=10, check=False, shell=False,
    )
    if still_exists.returncode == 0:
        raise RuntimeError("disposable blocking-lab image remains after cleanup")


def _worker() -> int:
    if len(sys.argv) != 2 or sys.argv[1] != "--in-container":
        return 2
    nft = "/usr/sbin/nft"
    existing = _run([nft, "list", "tables"])
    if existing.returncode != 0:
        raise RuntimeError("cannot inspect nftables inside the disposable container namespace")
    if "serverroamer_lab_adapter" in existing.stdout:
        raise RuntimeError("refusing to touch a pre-existing isolated adapter table")
    adapter_rules: list[str] = []
    with mock.patch(
        "serverroamer.response._run_nft",
        side_effect=lambda arguments, **kwargs: run_lab_nft(
            nft, arguments, kwargs, adapter_rules,
        ),
    ):
        return _worker_in_namespace(nft, adapter_rules)


def _worker_in_namespace(nft: str, adapter_rules: list[str]) -> int:
    production_table_created = False
    try:
        subprocess.run(
            ["/usr/sbin/ip", "link", "set", "lo", "up"], capture_output=True,
            text=True, timeout=5, check=True, shell=False,
        )
        setup = _run([nft, "-f", "-"], input_text=build_lab_ruleset())
        if setup.returncode:
            raise RuntimeError(f"isolated Docker table creation failed: {setup.stderr.strip()[:400]}")
        if not _require_lab_table(nft):
            raise RuntimeError("isolated Docker lab table disappeared")
        with tempfile.TemporaryDirectory(prefix="serverroamer-synthetic-auth-") as synthetic_dir:
            evidence, alerts, plan = build_synthetic_auth_attack_plan(
                Path(synthetic_dir) / "auth.log", attempts=10,
            )
        if len(evidence) != 10 or len(alerts) != 1 or len(plan) != 1 or plan[0].address != "8.8.8.8":
            raise RuntimeError("production collector/detector/planner did not produce the bounded synthetic auth block")
        subprocess.run(
            ["/usr/sbin/ip", "address", "add", "8.8.8.8/32", "dev", "lo"],
            capture_output=True, text=True, timeout=5, check=True, shell=False,
        )
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", 0))
        server.listen(8)
        server.settimeout(0.5)
        port = server.getsockname()[1]
        _connect_and_accept(server, port, source_address="8.8.8.8")
        adapter = NftablesEnforcer(
            enabled=True, user_approved=True,
            management_allowlist=("127.0.0.1/32",), recovery_confirmed=True,
        )
        private_dir = Path("/tmp/serverroamer-private")
        private_dir.mkdir(mode=0o700, exist_ok=True)
        private_dir.chmod(0o700)

        broker_config_path = private_dir / "config.json"
        broker_config_path.write_text(json.dumps({
            "schema_version": 1,
            "state_path": "/tmp/serverroamer-private/state.json",
            "audit_path": "/tmp/serverroamer-private/audit.jsonl",
            "response": {
                "enabled": True, "enforcement_enabled": True, "enforcement_approved": True,
                "management_allowlist": ["127.0.0.1/32"], "recovery_confirmed": True,
                "minimum_auth_failures": 10, "ttl_seconds": 300,
            },
            "allowlisted_ips": [],
        }), encoding="utf-8")
        broker_payload = _request_payload(evidence + alerts, collection_status="ok")

        with mock.patch.dict(
            "os.environ",
            {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"},
        ), mock.patch("serverroamer.response.ensure_rollback_watchdog", return_value=None), mock.patch(
            "serverroamer.response.arm_rollback_marker", return_value=None,
        ) as arm, mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch(
            "serverroamer.response.shutil.which", return_value="/usr/sbin/nft",
        ), mock.patch("serverroamer.response.validate_nft_ruleset"), mock.patch("serverroamer.response._run_nft",
            side_effect=lambda arguments, **kwargs: run_lab_nft(nft, arguments, kwargs, adapter_rules),
        ), mock.patch("serverroamer.automatic_response.NftablesEnforcer", return_value=adapter):
            encoded_request = json.dumps(broker_payload, separators=(",", ":")).encode()
            if len(encoded_request) > MAX_REQUEST_BYTES:
                raise RuntimeError("broker request exceeded its configured byte bound")
            broker_result = apply_request_in_privileged_worker(broker_payload, broker_config_path)
            if broker_result.get("applied") != 1:
                raise RuntimeError("privileged broker did not apply the recomputed synthetic auth plan")
            applied = broker_result["applied"]

            import os
            from .automatic_response import handle_connection

            second_evidence, second_alerts, _ = build_synthetic_auth_attack_plan(
                Path("/tmp/serverroamer-second-auth.log"),
                attempts=10,
                peer="1.1.1.1",
            )

            second_payload = _request_payload(
                second_evidence + second_alerts,
                collection_status="ok",
            )

            client, connection = socket.socketpair()

            with client, connection:
                client.settimeout(5)
                client.sendall(
                    json.dumps(second_payload).encode() + b"\n"
                )

                handle_connection(
                    connection,
                    config_path=broker_config_path,
                    expected_uid=os.getuid(),
                )

                with client.makefile("rb") as reader:
                    second_result = json.loads(reader.readline())

            if not second_result.get("ok"):
                raise RuntimeError(
                    f"Second broker request failed: {second_result}"
                )

            if second_result.get("applied") != 1:
                raise RuntimeError("Second enforcement failed")

            current = _run([
                nft, "list", "set", "inet",
                "serverroamer_lab_adapter",
                "temporary_sources_v4",
            ])

            if current.returncode or not all(
                peer in current.stdout
                for peer in ("8.8.8.8", "1.1.1.1")
            ):
                raise RuntimeError("Consecutive firewall entries not confirmed")

            audit = Path("/tmp/serverroamer-private/audit.jsonl")

            if not audit.is_file():
                raise RuntimeError("Broker audit was not persisted")

            if "temporary_source_block_applied" not in audit.read_text():
                raise RuntimeError("Applied-action audit missing")

            print("PASS: Consecutive enforcement and broker audit persistence")
        production_table_created = applied == 1
        if applied != 1:
            server.close()
            raise RuntimeError("production nftables adapter did not apply the synthetic attack candidate")
        if not arm.called:
            raise RuntimeError("production adapter did not arm its rollback marker")
        source_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        source_probe.settimeout(0.6)
        source_probe.bind(("8.8.8.8", 0))
        block_started = time.monotonic()
        try:
            source_probe.connect(("127.0.0.1", port))
        except TimeoutError:
            pass
        except OSError as exc:
            server.close()
            raise RuntimeError("adapter block probe failed for a reason other than a timed drop") from exc
        else:
            server.close()
            raise RuntimeError("production adapter did not block the synthetic attack source")
        finally:
            source_probe.close()
        if time.monotonic() - block_started > 1.5:
            server.close()
            raise RuntimeError("production adapter block was not active promptly")
        if not remove_production_table_from_lab(nft, adapter_rules):
            server.close()
            raise RuntimeError("production adapter table was not present for isolated recovery")
        _connect_and_accept(server, port, source_address="8.8.8.8")
        block = _run(
            [nft, "-f", "-"],
            input_text="add element inet serverroamer_lab lab_block_v4 { 8.8.8.8 timeout 3s }\n",
        )
        if block.returncode:
            server.close()
            raise RuntimeError(f"timed Docker-lab source insertion failed: {block.stderr.strip()[:400]}")
        blocked_at = time.monotonic()
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(0.6)
        probe.bind(("8.8.8.8", 0))
        try:
            probe.connect(("127.0.0.1", port))
        except TimeoutError:
            pass
        except OSError as exc:
            raise RuntimeError("connection failed for a reason other than the expected nftables drop") from exc
        else:
            probe.close()
            server.close()
            raise RuntimeError("connection succeeded while the timed nftables source block was active")
        finally:
            probe.close()
        if time.monotonic() - blocked_at > 2:
            server.close()
            raise RuntimeError("the source block was not observed before its TTL expired")
        expires = time.monotonic() + 8
        while time.monotonic() < expires:
            current = _run([nft, "list", "set", "inet", _LAB_TABLE, "lab_block_v4"])
            if current.returncode == 0 and "8.8.8.8" not in current.stdout:
                break
            time.sleep(0.1)
        else:
            server.close()
            raise RuntimeError("the timed source block did not expire within the bounded wait")
        _connect_and_accept(server, port, source_address="8.8.8.8")
        server.close()
        print(
            "PASS: synthetic auth-burst candidate was enforced by the production nftables adapter inside Docker. "
            "Traffic was blocked, rollback stayed armed, recovery was verified, "
            "and a separate timed set expired."
        )
        return 0
    finally:
        if production_table_created and adapter_rules:
            try:
                remove_production_table_from_lab(nft, adapter_rules)
            except (OSError, RuntimeError):
                pass
        try:
            lab_table_exists = _require_lab_table(nft)
        except RuntimeError:
            lab_table_exists = False
        if lab_table_exists:
            removed = _run([nft, "delete", "table", "inet", _LAB_TABLE])
            if removed.returncode:
                raise RuntimeError("failed to remove the marked lab table inside the disposable container")



def _connect_and_accept(
    server,
    port,
    *,
    source_address="127.0.0.1",
):
    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as client:
        client.settimeout(1)
        client.bind((source_address, 0))
        client.connect(("127.0.0.1", port))

        connection, peer = server.accept()

        with connection:
            if peer[0] != source_address:
                raise RuntimeError(
                    "Unexpected connection source"
                )



def validate_lab_ruleset(nft: str, ruleset: str, *, allow_table_declaration: bool = False) -> None:
    """Run candidate syntax checks in namespace after inserting a unique owned table name."""
    rewritten = ruleset
    if allow_table_declaration:
        rewritten = ruleset.replace(
            'table inet serverroamer { comment "Managed by ServerRoamer";',
            f'table inet {_LAB_TABLE} {{ comment "ServerRoamer isolated lab only";',
            1,
        )
        rewritten = rewritten.replace("inet serverroamer ", f"inet {_LAB_TABLE} ").replace(
            "temporary_sources_v4", "lab_block_production_v4",
        ).replace("temporary_sources_v6", "lab_block_production_v6")
    namespace_rules = rewritten
    if allow_table_declaration and "add element inet serverroamer_lab management_sources_v4" in rewritten:
        lines = rewritten.splitlines()
        declaration = [line for line in lines if line.startswith("table inet serverroamer_lab")]
        table_statements: list[str] = []
        for line in lines:
            is_statement = (
                line.startswith(("set ", "chain ", "ip ", "ip6 "))
            )
            if is_statement and line.strip() != "}":
                table_statements.append(line)
        namespace_rules = "\n".join([*declaration, *table_statements, "}", "}", ""])
    result = _run([nft, "--check", "--file", "-"], input_text=namespace_rules)
    if result.returncode:
        raise RuntimeError(f"isolated nftables syntax check failed: {result.stderr.strip()[:400]}")


def run_lab_nft(
    nft: str,
    arguments: list[str],
    options: dict[str, object],
    captured_rules: list[str],
) -> subprocess.CompletedProcess[str]:
    adapter_table = "serverroamer_lab_adapter"
    input_rules = options.get("input_text")
    if isinstance(input_rules, str):
        if 'comment "Managed by ServerRoamer"' in input_rules:
            rewritten = input_rules.replace(
                'table inet serverroamer { comment "Managed by ServerRoamer";',
                f'table inet {adapter_table} {{ comment "Managed by ServerRoamer";',
                1,
            ).replace("inet serverroamer ", f"inet {adapter_table} ")
            captured_rules.append(rewritten)
            translated = rewritten
        else:
            translated = input_rules.replace(
                "inet serverroamer ",
                f"inet {adapter_table} ",
            )
        result = _run([nft, "-f", "-"], input_text=translated)
        if result.returncode != 0:
            raise RuntimeError(f"isolated nft command failed: {result.stderr.strip()[:400]}")
        return result
    timeout_option = options.get("timeout", 5)
    timeout = timeout_option if isinstance(timeout_option, int) and not isinstance(timeout_option, bool) else 5
    table_marker = 'comment "Managed by ServerRoamer"'
    if any(item == "list" for item in arguments) and table_marker not in "\n".join(captured_rules):
        return _run(arguments, timeout=timeout)
    translated_arguments = [
        (adapter_table if index > 0 and arguments[index - 1] == "inet" and item == "serverroamer" else item)
        for index, item in enumerate(arguments)
    ]
    result = _run(translated_arguments, timeout=timeout)
    return result


def remove_production_table_from_lab(nft: str, adapter_rules: list[str]) -> bool:
    """Remove only the adapter-owned table in the lab; keep lab TTL rules independent."""
    adapter_table = "serverroamer_lab_adapter"
    if not adapter_rules or not any('comment "Managed by ServerRoamer"' in rules for rules in adapter_rules):
        raise RuntimeError("adapter table ownership was not recorded by the lab executor")
    current = _run([nft, "list", "table", "inet", adapter_table])
    if current.returncode != 0:
        if "No such file or directory" in current.stderr or "does not exist" in current.stderr:
            return False
        raise RuntimeError("cannot inspect adapter table before lab recovery")
    if 'comment "Managed by ServerRoamer"' not in current.stdout:
        raise RuntimeError("refusing to remove an unowned adapter table in the lab")
    deleted = _run([nft, "delete", "table", "inet", adapter_table])
    if deleted.returncode != 0:
        raise RuntimeError(f"adapter table removal failed in lab: {deleted.stderr.strip()[:250]}")
    verify = _run([nft, "list", "table", "inet", adapter_table])
    if verify.returncode == 0 or not any(
        text in verify.stderr for text in ("No such file or directory", "does not exist")
    ):
        raise RuntimeError("adapter table removal was not confirmed in lab")
    return True


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--in-container":
        return _worker()
    print(run_docker_blocking_smoke())
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"Docker blocking lab unavailable: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
