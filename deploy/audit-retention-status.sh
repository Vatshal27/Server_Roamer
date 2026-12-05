#!/bin/sh
# Run the checkout's read-only audit-retention report as the service user without
# granting the service account traversal rights into the operator's home directory.
set -eu
SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CONFIG=${SERVERROAMER_CONFIG:-/etc/serverroamer/config.json}
SERVICE_USER=serverroamer

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo from the ServerRoamer checkout: sudo sh deploy/audit-retention-status.sh" >&2
    exit 1
fi
if ! getent passwd "$SERVICE_USER" >/dev/null 2>&1; then
    echo "Required service account '$SERVICE_USER' is missing." >&2
    exit 1
fi
if [ ! -r "$CONFIG" ]; then
    echo "Runtime config is unavailable; no audit data was accessed." >&2
    exit 1
fi
for file in "$SOURCE_DIR"/src/serverroamer/*.py; do
    [ -f "$file" ] || { echo "No ServerRoamer Python modules found." >&2; exit 1; }
done
SERVICE_GROUP=$(id -gn "$SERVICE_USER")
TMP_DIR=$(mktemp -d /run/serverroamer-audit-status.XXXXXX)
cleanup() {
    if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR"
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
chown "root:$SERVICE_GROUP" "$TMP_DIR"
chmod 0750 "$TMP_DIR"
install -d -o root -g "$SERVICE_GROUP" -m 0750 "$TMP_DIR/src/serverroamer"
install -o root -g "$SERVICE_GROUP" -m 0640 "$SOURCE_DIR"/src/serverroamer/*.py "$TMP_DIR/src/serverroamer/"
runuser -u "$SERVICE_USER" -- env PYTHONPATH="$TMP_DIR/src" PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m serverroamer.cli --config "$CONFIG" --audit-retention-status
