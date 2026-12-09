#!/bin/sh
# Idempotent staging-friendly installer. Root required; service is NOT started.
set -eu
SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
INSTALL_DIR=/opt/serverroamer
CONFIG_DIR=/etc/serverroamer
CONFIG_PATH=$CONFIG_DIR/config.json
SERVICE_USER=serverroamer

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: sudo sh deploy/install-serverroamer.sh" >&2
    exit 1
fi
if [ ! -f "$SOURCE_DIR/pyproject.toml" ] || [ ! -f "$SOURCE_DIR/src/serverroamer/cli.py" ]; then
    echo "Run from a complete ServerRoamer source tree." >&2
    exit 1
fi
if [ -e "$INSTALL_DIR" ] || [ -e "$CONFIG_PATH" ]; then
    echo "Refusing to overwrite existing installation/config. Back up and remove it explicitly before retrying." >&2
    exit 1
fi

if ! getent passwd "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin "$SERVICE_USER"
fi
install -d -o root -g root -m 0755 "$INSTALL_DIR"
install -d -o root -g "$SERVICE_USER" -m 0750 "$CONFIG_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0700 /var/lib/serverroamer
install -d -o root -g root -m 0755 "$INSTALL_DIR/src/serverroamer"
install -m 0644 "$SOURCE_DIR"/src/serverroamer/*.py "$INSTALL_DIR/src/serverroamer/"
install -m 0644 "$SOURCE_DIR/src/serverroamer/rollback_watchdog.py" "$INSTALL_DIR/src/serverroamer/rollback_watchdog.py"
if [ -f "$SOURCE_DIR/src/serverroamer/py.typed" ]; then
    install -m 0644 "$SOURCE_DIR/src/serverroamer/py.typed" "$INSTALL_DIR/src/serverroamer/py.typed"
fi
install -m 0644 "$SOURCE_DIR/pyproject.toml" "$INSTALL_DIR/pyproject.toml"
install -m 0644 "$SOURCE_DIR/README.md" "$INSTALL_DIR/README.md"
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer.service" /etc/systemd/system/serverroamer.service
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-firewall-rollback.service" /etc/systemd/system/serverroamer-firewall-rollback.service
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-response.service" /etc/systemd/system/serverroamer-response.service
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-response.socket" /etc/systemd/system/serverroamer-response.socket
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-security-scan.service" /etc/systemd/system/serverroamer-security-scan.service
install -m 0644 "$SOURCE_DIR/deploy/systemd/serverroamer-security-scan.timer" /etc/systemd/system/serverroamer-security-scan.timer
install -m 0640 -o root -g "$SERVICE_USER" "$SOURCE_DIR/config.example.json" "$CONFIG_PATH"

PYTHONPATH="$INSTALL_DIR/src" python3 - "$CONFIG_PATH" <<'PY'
import os
os.environ["PYTHONPATH"] = "/opt/serverroamer/src"
import json
import sys
from pathlib import Path
path = Path(sys.argv[1])
config=json.loads(path.read_text(encoding="utf-8"))
config["state_path"] = "/var/lib/serverroamer/state.json"
config["audit_path"] = "/var/lib/serverroamer/audit.jsonl"
config.setdefault("security_scan", {})["enabled"] = True
config["security_scan"].setdefault("interval_hours", 24)
config["security_scan"].setdefault("max_packages", 5000)
config.setdefault("firewall", {})["enabled"] = False
config["firewall"]["allow_all_inbound"] = True
config["firewall"]["allow_tcp_ports"] = []
config["firewall"]["allow_udp_ports"] = []
path.write_text(json.dumps(config, separators=(",", ":")) + "\n", encoding="utf-8")
config = json.loads(path.read_text(encoding="utf-8"))
from serverroamer.config import load_config
load_config(path)
PY
chmod 0640 "$CONFIG_PATH"
chown root:"$SERVICE_USER" "$CONFIG_PATH"
if [ -r /var/log/auth.log ] && command -v setfacl >/dev/null 2>&1; then
    setfacl -m "u:$SERVICE_USER:r" /var/log/auth.log
fi
systemctl daemon-reload
systemctl enable serverroamer-firewall-rollback.service
systemctl start serverroamer-firewall-rollback.service
if ! systemctl is-active --quiet serverroamer-firewall-rollback.service; then
    echo "ERROR: rollback guard did not become active; observer remains stopped." >&2
    exit 1
fi
systemctl enable --now serverroamer-response.socket
if ! systemctl is-active --quiet serverroamer-response.socket; then
    echo "ERROR: response broker socket did not become active; observer remains stopped." >&2
    exit 1
fi
printf '%s\n' "Installed source and units; observer remains stopped and disabled." "The rollback guard is active and enabled but will remove only a marked ServerRoamer-owned nftables table on stop/shutdown." "Review $CONFIG_PATH and validate on a staging VM before enabling any blocking options."
