#!/usr/bin/env bash
# The gold border on the iPad, from the server. It comes by itself with every SSH session; this only adds words to it.
#   tools/gold.sh show [--for SECONDS] TEXT   what is being done. With --for it also stays between sessions, at most 600 s
#   tools/gold.sh off                         no text, no --for. A session that is open keeps its border
#   tools/gold.sh state                       is it on, which sessions, does the keeper run
# Needs IPADCC_HOST and IPADCC_KEY. No device lock: it must be possible to say something while a long job holds that.
set -euo pipefail
case "${1:-}" in show|off|state) ;; *) sed -n '2,6p' "$0"; exit 64 ;; esac
cmd="/var/jb/usr/bin/ipadcu gold"
for a in "$@"; do cmd+=" '${a//\'/\'\\\'\'}'"; done
exec ssh -i "${IPADCC_KEY:-$HOME/.ssh/id_ed25519}" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 \
  "mobile@${IPADCC_HOST:?set IPADCC_HOST to the iPad address}" "$cmd" < /dev/null
