#!/bin/sh
# Drops privileges from root to the configured runtime UID/GID before running
# bitwarden-exporter so exported backup files match host ownership.
set -eu

# If already started as a non-root user (e.g. `docker run --user`), run directly.
if [ "$(id -u)" != "0" ]; then
    exec /usr/local/bin/bitwarden-exporter "$@"
fi

TARGET_UID="${UID}"
TARGET_GID="${GID}"

case "$TARGET_UID" in
    ''|*[!0-9]*)
        echo "error: UID must be a non-negative integer (got '$TARGET_UID')" >&2
        exit 1
        ;;
esac

case "$TARGET_GID" in
    ''|*[!0-9]*)
        echo "error: GID must be a non-negative integer (got '$TARGET_GID')" >&2
        exit 1
        ;;
esac

# Point HOME to a directory writable by the target UID/GID so Node.js/bw never
# fail trying to access /root.
if [ -d /home/exporter ] && chown "${TARGET_UID}:${TARGET_GID}" /home/exporter 2>/dev/null; then
    export HOME=/home/exporter
else
    export HOME=/tmp
fi

# Ensure OUTPUT_DIR exists and is writable by the target UID/GID without
# unnecessarily altering ownership on host-mounted volumes that are already writable.
OUT_DIR="${OUTPUT_DIR:-/backups}"
mkdir -p "$OUT_DIR"
if ! setpriv --reuid="$TARGET_UID" --regid="$TARGET_GID" --clear-groups -- test -w "$OUT_DIR"; then
    chown "${TARGET_UID}:${TARGET_GID}" "$OUT_DIR" 2>/dev/null || true
fi

# Use exec + setpriv (pre-installed via util-linux) so bitwarden-exporter
# becomes PID 1 and receives SIGINT/SIGTERM directly.
exec setpriv --reuid="$TARGET_UID" --regid="$TARGET_GID" --clear-groups -- /usr/local/bin/bitwarden-exporter "$@"
