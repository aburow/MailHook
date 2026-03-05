#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Anthony Burow <https://github.com/aburow>

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
UV_BIN=${UV_BIN:-"$SCRIPT_DIR/.bootstrap/uv"}

mkdir -p "$SCRIPT_DIR/.bootstrap"

if [ ! -x "$UV_BIN" ]; then
  ARCH=$(uname -m)
  OS=$(uname -s)

  if [ "$OS" != "Linux" ] || [ "$ARCH" != "x86_64" ]; then
    echo "Unsupported platform: $OS $ARCH" >&2
    exit 1
  fi

  TMPDIR=$(mktemp -d)
  trap 'rm -rf "$TMPDIR"' EXIT INT TERM

  curl -fL -o "$TMPDIR/uv.tar.gz" \
    https://github.com/astral-sh/uv/releases/latest/download/uv-x86_64-unknown-linux-musl.tar.gz
  tar -xzf "$TMPDIR/uv.tar.gz" -C "$TMPDIR"

  if [ -x "$TMPDIR/uv-x86_64-unknown-linux-musl/uv" ]; then
    install -m 0755 "$TMPDIR/uv-x86_64-unknown-linux-musl/uv" "$UV_BIN"
  else
    install -m 0755 "$TMPDIR/uv" "$UV_BIN"
  fi
fi

"$UV_BIN" venv .venv
"$UV_BIN" pip install --python .venv/bin/python ruff pytest
