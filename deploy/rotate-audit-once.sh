#!/bin/sh
# One operator-approved local-only audit rotation. Seals the active chain as a
# new immutable local archive, resets only the active log, and preserves all
# pre-existing sealed archives. This does NOT create/verify an off-host copy.
set -eu
SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CONFIG=${SERVERROAMER_CONFIG:-/etc/serverroamer/config.json}
SERVICE_USER=serverroamer

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo from the ServerRoamer checkout: sudo sh deploy/rotate-audit-once.sh" >&2
    exit 1
fi
if ! getent passwd "$SERVICE_USER" >/dev/null 2>&1; then
    echo "Required service account '$SERVICE_USER' is missing; rotation aborted." >&2
    exit 1
fi
if [ ! -r "$CONFIG" ]; then
    echo "Runtime config is unavailable; rotation aborted." >&2
    exit 1
fi
TMP_DIR=$(mktemp -d /run/serverroamer-rotate.XXXXXX)
cleanup() {
    if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR"
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
SERVICE_GROUP=$(id -gn "$SERVICE_USER")
chown "root:$SERVICE_GROUP" "$TMP_DIR"
chmod 0750 "$TMP_DIR"
install -d -o root -g "$SERVICE_GROUP" -m 0750 "$TMP_DIR/src/serverroamer"
install -o root -g "$SERVICE_GROUP" -m 0640 "$SOURCE_DIR"/src/serverroamer/*.py "$TMP_DIR/src/serverroamer/"
run_status() {
    runuser -u "$SERVICE_USER" -- env PYTHONPATH="$TMP_DIR/src" PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m serverroamer.cli --config "$CONFIG" --audit-retention-status
}
BEFORE=$(run_status) || { echo "Pre-rotation integrity/status check failed; no rotation performed." >&2; exit 1; }
printf 'Pre-rotation status:\n%s\n' "$BEFORE"
PLAN=$(printf '%s\n' "$BEFORE" | /usr/bin/python3 -c 'import json,sys; d=json.load(sys.stdin); n=d.get("sealed_archive_count"); usage=d.get("audit_usage_percent"); names=[x.get("name") for x in d.get("sealed_archives",[]) if isinstance(x,dict)]; valid=d.get("audit_valid") is True and isinstance(n,int) and not isinstance(n,bool) and len(names)==n and isinstance(usage,(int,float)) and usage>=90 and 0<=n<20; print(json.dumps({"retention":n+1,"archives":names}) if valid else ""); raise SystemExit(0 if valid else 1)') || {
    echo "Rotation refused: require a valid audit at >=90% capacity and room to preserve every existing archive plus the new one. No rotation occurred." >&2
    exit 1
}
RETAIN=$(printf '%s\n' "$PLAN" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["retention"])')
echo "Proceeding with exactly one LOCAL-ONLY rotation, retaining all prior sealed archives; no remote WORM copy is verified."
runuser -u "$SERVICE_USER" -- env PYTHONPATH="$TMP_DIR/src" PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m serverroamer.cli --config "$CONFIG" --rotate-audit --retain-audit-archives "$RETAIN"
AFTER=$(run_status) || { echo "Post-rotation audit verification failed. Do not update; preserve all evidence for investigation." >&2; exit 2; }
printf 'Post-rotation status:\n%s\n' "$AFTER"
if ! printf '%s\n' "$BEFORE" | /usr/bin/python3 -c 'import json,sys; b=json.load(sys.stdin); json.dump({"archives":[x["name"] for x in b["sealed_archives"] if isinstance(x,dict) and isinstance(x.get("name"),str)]},sys.stdout)' > "$TMP_DIR/before.json"; then
    echo "Could not parse pre-rotation status. Do not update; inspect all archives." >&2
    exit 2
fi
if ! printf '%s\n' "$AFTER" | /usr/bin/python3 -c 'import json,sys; json.dump(json.load(sys.stdin),sys.stdout)' > "$TMP_DIR/after.json"; then
    echo "Could not parse post-rotation status. Do not update; inspect all archives." >&2
    exit 2
fi
if ! /usr/bin/python3 - "$TMP_DIR/before.json" "$TMP_DIR/after.json" <<'PY'
import json
import sys
before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))
old_names = set(before["archives"])
new_names = {item["name"] for item in after.get("sealed_archives", []) if isinstance(item, dict) and isinstance(item.get("name"), str)}
valid = after.get("audit_valid") is True and len(new_names) == len(old_names) + 1 and old_names <= new_names and after.get("evidence_deleted") is False
raise SystemExit(0 if valid else 1)
PY
then
    echo "Post-rotation archive preservation check failed. Do not update; inspect files." >&2
    exit 2
fi
echo "Verified: active chain is valid and every previous sealed archive remains. This was local-only, with no S3/WORM receipt. Review this output before separately running deploy/update-serverroamer.sh."
