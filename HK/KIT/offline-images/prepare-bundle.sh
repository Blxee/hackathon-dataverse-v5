#!/usr/bin/env sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUTPUT_DIR=${1:-"$SCRIPT_DIR/bundle"}
PYTHON_BIN=${PYTHON_BIN:-python3}
exec "$PYTHON_BIN" "$SCRIPT_DIR/bundle_tool.py" prepare --output "$OUTPUT_DIR"

