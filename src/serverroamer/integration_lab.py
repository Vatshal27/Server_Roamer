import subprocess
import sys
import time


CHECKS = (
    ("Regression suite", [
        "-m", "unittest", "discover", "-s", "tests"
    ], 60),
    ("Docker enforcement", [
        "-m", "serverroamer.blocking_docker_lab"
    ], 600),
    ("Namespace expiration and recovery", [
        "-m", "serverroamer.blocking_lab"
    ], 60),
)


def main():
    started = time.monotonic()
    failed = []

    for name, args, timeout in CHECKS:
        print(f"\n=== {name} ===", flush=True)

        try:
            result = subprocess.run(
                [sys.executable, *args],
                timeout=timeout,
                check=False,
            )

            if result.returncode:
                failed.append(name)
        except subprocess.TimeoutExpired:
            failed.append(name)

    print("\n=== INTEGRATION SUMMARY ===")
    print(f"Passed: {len(CHECKS) - len(failed)}/{len(CHECKS)}")
    print(f"Failed: {len(failed)}")
    print(f"Duration: {time.monotonic() - started:.2f}s")

    for name in failed:
        print(f"FAIL: {name}")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
