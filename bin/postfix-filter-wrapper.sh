#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Anthony Burow <https://github.com/aburow>

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export PYTHONUNBUFFERED=1
ENV_FILE=${MAILHOOK_ENV_FILE:-/etc/mailhook/mailhook.env}
PYTHON_BIN=${MAILHOOK_PYTHON_BIN:-"$SCRIPT_DIR/.venv/bin/python"}

if [ -f "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi

exec "$PYTHON_BIN" "$SCRIPT_DIR/mailhook.py" filter \
  --sender "$1" \
  --recipient "$2" \
  --queue-id "$3"
