#!/usr/bin/env bash
set -euo pipefail

if command -v gdb >/dev/null 2>&1; then
  echo "gdb already available on PATH: $(command -v gdb)"
  gdb --version | head -n 1
  exit 0
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "::warning::gdb is not on PATH and apt-get is unavailable; post-run debugger probe may report unavailable"
  exit 1
fi

echo "gdb not found on PATH; installing via apt-get"
if [ "$(id -u)" -eq 0 ]; then
  DEBIAN_FRONTEND=noninteractive apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gdb
elif command -v sudo >/dev/null 2>&1; then
  sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update
  sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gdb
else
  echo "::warning::gdb is not on PATH, current user is non-root, and sudo is unavailable"
  exit 1
fi

if ! command -v gdb >/dev/null 2>&1; then
  echo "::warning::gdb still not found on PATH after apt-get install"
  exit 1
fi

echo "Installed gdb: $(command -v gdb)"
gdb --version | head -n 1
