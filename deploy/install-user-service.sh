#!/bin/sh
# Install ServerRoamer for the current user and activate its user-systemd unit.
# No sudo, system firewall, system account, or cloud changes are made.
set -eu
SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
INSTALL_DIR="$HOME/.local/share/serverroamer"
CONFIG_DIR="$HOME/.config/serverroamer"
STATE_DIR="$HOME/.local/state/serverroamer"
UNIT_DIR="$HOME/.config/systemd/user"
CONFIG_PATH="$CONFIG_DIR/config.json"
UNIT_PATH="$UNIT_DIR/serverroamer.service"

if [ "$(id -u)" -eq 0 ]; then
    echo "Do not run this user installer as root." >&2
    exit 1
fi
if [ -e "$INSTALL_DIR" ] || [ -e "$CONFIG_PATH" ] || [ -e "$UNIT_PATH" ]; then
    echo "Refusing to overwrite existing user install/config/unit. Back up and remove explicitly before retrying." >&2
    exit 1
fi
if [ ! -r /var/log/auth.log ]; then
    echo "Cannot start a useful user service: /var/log/auth.log is not readable. Configure a readable source first." >&2
    exit 1
fi
install -d -m 0700 "$INSTALL_DIR" "$STATE_DIR" "$CONFIG_DIR"
install -d -m 0755 "$UNIT_DIR" "$INSTALL_DIR/src/serverroamer"
install -m 0644 "$SOURCE_DIR"/src/serverroamer/*.py "$INSTALL_DIR/src/serverroamer/"
install -m 0644 "$SOURCE_DIR"/pyproject.toml "$INSTALL_DIR/pyproject.toml"
install -m 0600 "$SOURCE_DIR/config.example.json" "$CONFIG_PATH"
python3 - "$CONFIG_PATH" <<'PY'
import json
import sys
from pathlib import Path
path = Path(sys.argv[1])
config = json.loads(path.read_text(encoding="utf-8"))
config["state_path"] = str(Path.home() / ".local/state/serverroamer/state.json")
config["audit_path"] = str(Path.home() / ".local/state/serverroamer/audit.jsonl")
path.write_text(json.dumps(config, separators=(",", ":")) + "\n", encoding="utf-8")
PY
chmod 0600 "$CONFIG_PATH"
sed "s|%h|$HOME|g" "$SOURCE_DIR/deploy/systemd/serverroamer.user.service" > "$UNIT_PATH"
chmod 0644 "$UNIT_PATH"
systemctl --user daemon-reload
systemctl --user enable --now serverroamer.service
systemctl --user --no-pager --full status serverroamer.service
