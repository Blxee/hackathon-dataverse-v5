#!/usr/bin/env sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUNDLE_DIR=${1:-"$SCRIPT_DIR/bundle"}
ACTION=${2:-load}
case "$ACTION" in
  load|verify) ;;
  *) echo "Usage: $0 [bundle-directory] [load|verify]" >&2; exit 2 ;;
esac
PYTHON_BIN=${PYTHON_BIN:-python3}
exec "$PYTHON_BIN" "$SCRIPT_DIR/bundle_tool.py" "$ACTION" --bundle "$BUNDLE_DIR"

