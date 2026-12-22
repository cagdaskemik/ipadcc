#!/usr/bin/env bash
# Run a command that uses the iPad under the shared "device" lock.
exec "$(dirname "$(readlink -f "$0")")/delivery/lockrun.sh" device "$@"
