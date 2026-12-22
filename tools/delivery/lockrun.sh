#!/usr/bin/env bash
# Run a command under one of the two shared locks: lockrun.sh device|box command [args...]
# "device" is the iPad, "box" is the build machine.
# Exclusive flock on $HOME/.cache/ipadcc-<kind>.lock, held for the child's whole lifetime.
#  - The lock file is never unlinked or replaced; only its content (holder note) is rewritten.
#  - Nesting is refused: if any ipadcc lock is already held by an ancestor (IPADCC_LOCK_HELD), exit 70.
#    Only the outermost driver locks; drivers check IPADCC_LOCK_HELD themselves to avoid re-locking.
#  - Wait limit: IPADCC_LOCK_WAIT seconds (default 1800, 0 = try once). Timeout exits 75.
#  - Child exit status is propagated; signal death becomes 128+N.
#  - Without a TTY the child runs in its own process group and INT/TERM/HUP/QUIT are forwarded to it.
#    With a TTY the child runs in the foreground (terminal signals reach it directly).
#  - The lock descriptor is inherited by the child, so killing the wrapper (even SIGKILL) does not
#    release the lock while the child still runs.
set -u
kind=${1:-}
case "$kind" in device|box) ;; *) echo "lockrun: kind must be device or box" >&2; exit 64;; esac
shift
[ $# -ge 1 ] || { echo "usage: ${0##*/} command [args...]" >&2; exit 64; }
if [ -n "${IPADCC_LOCK_HELD:-}" ]; then
  echo "lockrun: refusing nested $kind lock (already holding: $IPADCC_LOCK_HELD)" >&2
  exit 70
fi
dir="$HOME/.cache"
lock="$dir/ipadcc-$kind.lock"
umask 077
mkdir -p "$dir" || exit 71
[ -O "$dir" ] || { echo "lockrun: $dir not owned by $(id -un)" >&2; exit 71; }
wait_s=${IPADCC_LOCK_WAIT:-1800}
case "$wait_s" in ''|*[!0-9]*) echo "lockrun: bad IPADCC_LOCK_WAIT" >&2; exit 64;; esac
exec 9>>"$lock" || exit 71
if ! flock -n 9; then
  [ "$wait_s" -eq 0 ] && { echo "lockrun: $kind lock busy: $(head -c 300 "$lock" 2>/dev/null)" >&2; exit 75; }
  echo "lockrun: waiting up to ${wait_s}s for $kind lock held by: $(head -c 300 "$lock" 2>/dev/null)" >&2
  flock -w "$wait_s" 9 || { echo "lockrun: timed out waiting for $kind lock" >&2; exit 75; }
fi
# Holder note (no arguments recorded: they could carry paths or tokens).
printf 'pid=%s kind=%s cmd=%s cwd=%s since=%s\n' "$$" "$kind" "${1##*/}" "$PWD" "$(date -u +%FT%TZ)" > "$lock"
export IPADCC_LOCK_HELD=$kind

if [ -t 0 ] && [ -t 1 ]; then
  "$@"
  exit $?
fi

set -m
"$@" &
child=$!
set +m
fwd() { kill -s "$1" -- "-$child" 2>/dev/null || kill -s "$1" "$child" 2>/dev/null; }
trap 'fwd INT' INT
trap 'fwd TERM' TERM
trap 'fwd HUP' HUP
trap 'fwd QUIT' QUIT
while :; do
  wait "$child"; st=$?
  # wait returns >128 when interrupted by a trapped signal; loop until the child is really gone.
  kill -0 "$child" 2>/dev/null || break
done
exit "$st"
