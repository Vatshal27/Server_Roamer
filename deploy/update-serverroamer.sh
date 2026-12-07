#!/bin/sh
# Carefully update the observer and dormant rollback watchdog. Preserves host
# config/state, validates audit integrity, backs up sources/units, and does not
# apply firewall rules or activate automatic blocking.
set -eu
SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ENABLE_ROLLING_AUDIT=0
if [ "${1:-}" = "--enable-rolling-audit" ]; then
    echo "NOTICE: enabling rolling local-only retention; older audit evidence may be permanently lost and chain continuity will break." >&2
    printf 'Type exactly ENABLE ROLLING AUDIT to continue: ' >&2
    IFS= read -r ACKNOWLEDGEMENT
    if [ "$ACKNOWLEDGEMENT" != "ENABLE ROLLING AUDIT" ]; then
        echo "Rolling retention not enabled; no deployment changes made." >&2
        exit 2
    fi
    ENABLE_ROLLING_AUDIT=1
    shift
fi
if [ "$#" -ne 0 ]; then
    echo "Usage: sudo sh deploy/update-serverroamer.sh [--enable-rolling-audit]" >&2
    exit 2
fi
INSTALL_DIR=/opt/serverroamer
CONFIG=/etc/serverroamer/config.json
SERVICE_USER=serverroamer
UNIT_DIR=/etc/systemd/system
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP_DIR=/var/backups/serverroamer/$STAMP
AUDIT_PATH=/var/lib/serverroamer/audit.jsonl

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: sudo sh deploy/update-serverroamer.sh" >&2
    exit 1
fi
for file in "$SOURCE_DIR/src/serverroamer/cli.py" "$SOURCE_DIR/src/serverroamer/security_scan.py" "$SOURCE_DIR/src/serverroamer/rollback_watchdog.py" "$SOURCE_DIR/src/serverroamer/automatic_response.py" "$SOURCE_DIR/config.example.json" "$SOURCE_DIR/deploy/systemd/serverroamer.service" "$SOURCE_DIR/deploy/systemd/serverroamer-firewall-rollback.service" "$SOURCE_DIR/deploy/systemd/serverroamer-response.service" "$SOURCE_DIR/deploy/systemd/serverroamer-response.socket" "$SOURCE_DIR/deploy/systemd/serverroamer-security-scan.service" "$SOURCE_DIR/deploy/systemd/serverroamer-security-scan.timer"; do
    if [ ! -f "$file" ]; then echo "Missing required source file: $file" >&2; exit 1; fi
done
if [ ! -d "$INSTALL_DIR/src/serverroamer" ] || [ ! -f "$CONFIG" ]; then
    echo "Existing system install/config not found; use deploy/install-serverroamer.sh instead." >&2
    exit 1
fi
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    echo "Required service account '$SERVICE_USER' is missing." >&2
    exit 1
fi
if [ -e "$BACKUP_DIR" ]; then echo "Backup path already exists: $BACKUP_DIR" >&2; exit 1; fi
if [ ! -x "$(command -v runuser || true)" ]; then
    echo "runuser is required for service-identity audit preflight; update aborted." >&2
    exit 1
fi
python3 - "$CONFIG" "$AUDIT_PATH" "$SOURCE_DIR" "$ENABLE_ROLLING_AUDIT" <<'PY'
import pwd
import sys
from pathlib import Path

config_path, audit_path, source_dir = map(Path, sys.argv[1:4])
enable_rolling_audit = sys.argv[4] == "1"
sys.path.insert(0, str(source_dir / "src"))
from serverroamer.config import load_config

try:
    loaded = load_config(config_path)
except Exception as exc:
    raise SystemExit(f"Runtime config is invalid; update aborted ({exc.__class__.__name__}).") from None
if loaded.audit_path != audit_path:
    raise SystemExit("Configured audit path differs from the protected runtime audit; update aborted.")
rolling_already_approved = (
    loaded.audit_retention_policy == "rolling_delete_oldest"
    and loaded.audit_retention_acknowledge_data_loss is True
)

if loaded.audit_retention_policy == "rolling_delete_oldest":
    if not rolling_already_approved:
        raise SystemExit("Rolling audit retention has not been acknowledged.")

if rolling_already_approved and not enable_rolling_audit:
    print("Existing approved rolling audit policy retained.")
limit = 10_000_000 if enable_rolling_audit else loaded.max_audit_bytes
try:
    audit_info = audit_path.lstat()
except FileNotFoundError:
    audit_size = 0
else:
    import stat
    if not stat.S_ISREG(audit_info.st_mode) or audit_info.st_nlink != 1 or audit_info.st_uid != pwd.getpwnam("serverroamer").pw_uid:
        raise SystemExit("Audit path is not a regular file; update aborted without changing it.")
    audit_size = audit_info.st_size
if audit_size > limit:
    raise SystemExit("Audit exceeds the selected retention cap; update aborted without changing it.")
if not (enable_rolling_audit or rolling_already_approved) and audit_size >= int(limit * 0.9):
    print("Audit is at least 90% of configured capacity. Stop here; do not truncate or delete the audit/checkpoint.", file=sys.stderr)
    print("Review a separately approved retention migration before retrying.", file=sys.stderr)
    raise SystemExit(1)
PY
SERVICE_GROUP=$(id -gn "$SERVICE_USER")
PREFLIGHT_DIR=$(mktemp -d /run/serverroamer-update.XXXXXX)
chown "root:$SERVICE_GROUP" "$PREFLIGHT_DIR"
chmod 0750 "$PREFLIGHT_DIR"
install -d -o root -g "$SERVICE_GROUP" -m 0750 "$PREFLIGHT_DIR/src/serverroamer"
install -o root -g "$SERVICE_GROUP" -m 0640 "$SOURCE_DIR"/src/serverroamer/*.py "$PREFLIGHT_DIR/src/serverroamer/"
install -o root -g "$SERVICE_GROUP" -m 0640 "$SOURCE_DIR"/src/serverroamer/rollback_watchdog.py "$PREFLIGHT_DIR/src/serverroamer/rollback_watchdog.py"
trap 'rm -rf -- "$PREFLIGHT_DIR"' EXIT
if ! runuser -u "$SERVICE_USER" -- env PYTHONPATH="$PREFLIGHT_DIR/src" PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m serverroamer.cli --config "$CONFIG" --verify-audit; then
    echo "Audit integrity preflight failed as the service account; update aborted without changing the installation." >&2
    exit 1
fi
install -d -o root -g root -m 0700 "$BACKUP_DIR"
cp -a "$INSTALL_DIR/src/serverroamer" "$BACKUP_DIR/serverroamer-source"
cp -a "$CONFIG" "$BACKUP_DIR/config.json"
if [ -f /etc/serverroamer/dependency-requirements.txt ]; then cp -a /etc/serverroamer/dependency-requirements.txt "$BACKUP_DIR/dependency-requirements.txt"; fi
cp -a "$UNIT_DIR/serverroamer.service" "$BACKUP_DIR/serverroamer.service"
if [ -f "$UNIT_DIR/serverroamer-firewall-rollback.service" ]; then cp -a "$UNIT_DIR/serverroamer-firewall-rollback.service" "$BACKUP_DIR/serverroamer-firewall-rollback.service"; fi
if [ -f "$UNIT_DIR/serverroamer-response.service" ]; then cp -a "$UNIT_DIR/serverroamer-response.service" "$BACKUP_DIR/serverroamer-response.service"; fi
if [ -f "$UNIT_DIR/serverroamer-response.socket" ]; then cp -a "$UNIT_DIR/serverroamer-response.socket" "$BACKUP_DIR/serverroamer-response.socket"; fi
if [ -f "$UNIT_DIR/serverroamer-security-scan.service" ]; then cp -a "$UNIT_DIR/serverroamer-security-scan.service" "$BACKUP_DIR/serverroamer-security-scan.service"; fi
if [ -f "$UNIT_DIR/serverroamer-security-scan.timer" ]; then cp -a "$UNIT_DIR/serverroamer-security-scan.timer" "$BACKUP_DIR/serverroamer-security-scan.timer"; fi
install -d -o root -g root -m 0755 "$INSTALL_DIR/src/serverroamer"
find "$INSTALL_DIR/src/serverroamer" -maxdepth 1 -type f -name '*.py' -delete
install -m 0644 "$SOURCE_DIR"/src/serverroamer/*.py "$INSTALL_DIR/src/serverroamer/"
if [ -f "$SOURCE_DIR/src/serverroamer/py.typed" ]; then
    install -m 0644 "$SOURCE_DIR/src/serverroamer/py.typed" "$INSTALL_DIR/src/serverroamer/py.typed"
fi
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer.service" "$UNIT_DIR/serverroamer.service"
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-firewall-rollback.service" "$UNIT_DIR/serverroamer-firewall-rollback.service"
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-response.service" "$UNIT_DIR/serverroamer-response.service"
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-response.socket" "$UNIT_DIR/serverroamer-response.socket"
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-security-scan.service" "$UNIT_DIR/serverroamer-security-scan.service"
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-security-scan.timer" "$UNIT_DIR/serverroamer-security-scan.timer"

python3 - "$CONFIG" "$SERVICE_USER" "$SOURCE_DIR" "$ENABLE_ROLLING_AUDIT" <<'PY'
import json
import os
import pwd
import sys
from pathlib import Path
config_path = Path(sys.argv[1])
service_user = pwd.getpwnam(sys.argv[2])
source_dir = Path(sys.argv[3])
enable_rolling_audit = sys.argv[4] == "1"
config = json.loads(config_path.read_text(encoding="utf-8"))
sys.path.insert(0, str(source_dir / "src"))
config["state_path"] = "/var/lib/serverroamer/state.json"
config["audit_path"] = "/var/lib/serverroamer/audit.jsonl"
if enable_rolling_audit:
    print("Accepted loss of local audit history is required for rolling retention.", file=sys.stderr)
    config["audit_retention_policy"] = "rolling_delete_oldest"
    config["audit_retention_acknowledge_data_loss"] = True
    config["max_audit_bytes"] = 10_000_000
scan = config.setdefault("security_scan", {})
scan["enabled"] = True
scan.setdefault("interval_hours", 24)
scan.setdefault("max_packages", 5000)
firewall = config.setdefault("firewall", {})
firewall["enabled"] = False
firewall["allow_all_inbound"] = True
firewall["allow_tcp_ports"] = []
firewall["allow_udp_ports"] = []
tmp = config_path.with_name(config_path.name + ".new")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(config, handle, separators=(",", ":"))
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chown(tmp, 0, service_user.pw_gid)
    from serverroamer.config import load_config
    candidate = load_config(tmp)
    expected_state = Path("/var/lib/serverroamer/state.json")
    expected_audit = Path("/var/lib/serverroamer/audit.jsonl")
    if candidate.state_path != expected_state or candidate.audit_path != expected_audit:
        raise SystemExit("Updater-generated runtime state paths failed validation; live config was preserved.")
    os.replace(tmp, config_path)
except BaseException:
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    raise
PY
chmod 0640 "$CONFIG"
chown root:"$SERVICE_USER" "$CONFIG"
if [ -r /var/log/auth.log ] && command -v setfacl >/dev/null 2>&1; then
    setfacl -m "u:$SERVICE_USER:r" /var/log/auth.log
fi

# Restore the account ACL after rsyslog rotation; preserve the current policy
# and alter only its existing postrotate hook.
LOGROTATE=/etc/logrotate.d/rsyslog
if [ -f "$LOGROTATE" ] && command -v setfacl >/dev/null 2>&1; then
    python3 - "$LOGROTATE" "$BACKUP_DIR" <<'PY'
import os
import sys
from pathlib import Path
path = Path(sys.argv[1])
backup = Path(sys.argv[2]) / "logrotate-rsyslog"
original = path.read_bytes()
text = original.decode("utf-8")
if text.count("postrotate") != 1 or text.count("endscript") != 1 or "rsyslog-rotate" not in text:
    raise SystemExit("Unexpected rsyslog logrotate structure; no change made.")
needle = "\t\t/usr/lib/rsyslog/rsyslog-rotate"
hook = "\t\t# serverroamer log ACL: grant read after rotation\n\t\t/usr/bin/setfacl -m u:serverroamer:r /var/log/auth.log"
if hook not in text:
    if needle not in text:
        raise SystemExit("Cannot locate rsyslog rotate command; no change made.")
    backup.write_bytes(original)
    text = text.replace(needle, needle + "\n" + hook, 1)
else:
    print("Existing rsyslog ACL hook present; left unchanged.")
if text == original.decode("utf-8"):
    raise SystemExit(0)
tmp = path.with_name(path.name + ".serverroamer-new")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.chown(tmp, 0, 0)
    os.replace(tmp, path)
    dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except BaseException:
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    raise
PY
fi

systemd-analyze verify "$UNIT_DIR/serverroamer.service" "$UNIT_DIR/serverroamer-firewall-rollback.service" "$UNIT_DIR/serverroamer-response.service" "$UNIT_DIR/serverroamer-response.socket" "$UNIT_DIR/serverroamer-security-scan.service" "$UNIT_DIR/serverroamer-security-scan.timer"
if logrotate --debug /etc/logrotate.conf >/dev/null 2>&1; then
    :
else
    echo "ERROR: logrotate debug validation failed; installed backup remains at $BACKUP_DIR" >&2
    exit 1
fi
systemctl daemon-reload
systemctl enable --now serverroamer-response.socket
if ! systemctl is-active --quiet serverroamer-response.socket; then
    echo "ERROR: response broker socket did not become active; no automatic response is available. Backup: $BACKUP_DIR" >&2
    exit 1
fi
systemctl enable serverroamer-firewall-rollback.service
if ! systemctl is-active --quiet serverroamer-firewall-rollback.service; then
    systemctl start serverroamer-firewall-rollback.service
fi
if ! systemctl is-active --quiet serverroamer-firewall-rollback.service; then
    echo "ERROR: rollback guard did not become active; no firewall rules were applied. Backup: $BACKUP_DIR" >&2
    exit 1
fi
systemctl restart serverroamer.service
if ! systemctl is-active --quiet serverroamer.service; then
    echo "ERROR: updated monitor did not become active; backup remains at $BACKUP_DIR" >&2
    systemctl --no-pager --full status serverroamer.service || true
    journalctl -u serverroamer.service -n 30 --no-pager -o cat || true
    exit 1
fi
systemctl enable --now serverroamer-security-scan.timer
# APT/Pro inventory is best-effort and explicitly reports partial coverage.
# Keep the monitor deployment successful if the optional scan command fails;
# the oneshot's journal and failed status remain visible for diagnosis.
if ! systemctl start serverroamer-security-scan.service; then
    echo "WARNING: security inventory failed; monitor was updated, inspect its journal." >&2
    systemctl --no-pager --full status serverroamer-security-scan.service || true
    journalctl -u serverroamer-security-scan.service -n 15 --no-pager -o cat || true
fi
if ! systemctl is-active --quiet serverroamer.service; then
    echo "ERROR: monitor is no longer active after inventory run; backup remains at $BACKUP_DIR" >&2
    systemctl --no-pager --full status serverroamer.service || true
    journalctl -u serverroamer.service -n 30 --no-pager -o cat || true
    exit 1
fi
printf 'UPDATE_COMPLETE backup=%s\n' "$BACKUP_DIR"
printf 'Backup: %s\n' "$BACKUP_DIR"
systemctl --no-pager --full status serverroamer.service serverroamer-firewall-rollback.service serverroamer-response.socket serverroamer-security-scan.timer
journalctl -u serverroamer.service -n 5 --no-pager -o cat
journalctl -u serverroamer-security-scan.service -n 5 --no-pager -o cat
