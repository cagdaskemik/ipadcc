#!/usr/bin/env bash
# Run one heavy job on the build machine (scan, rewrite, signing, packaging) under the shared "box" lock.
exec "$(dirname "$(readlink -f "$0")")/delivery/lockrun.sh" box "$@"
