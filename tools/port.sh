#!/usr/bin/env bash
# Build the .deb for one exact Claude Code version: tools/port.sh 2.1.354. The steps and settings are in tools/port.py.
cd "$(dirname "$(readlink -f "$0")")/.." || exit
export PYTHONDONTWRITEBYTECODE=1
tools/doctor -q || exit
exec python3 -m tools.port "$@"
