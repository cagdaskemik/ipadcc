#!/usr/bin/env bash
# Lock wrapper tests. Uses a private HOME so the real shared locks are never touched.
# Simulates a second worktree by copying the wrappers to another directory.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/ipadcc-locktest.XXXXXX")
trap 'rm -rf "$T"' EXIT
export HOME="$T/home"; mkdir -p "$HOME"
unset IPADCC_LOCK_HELD
A="$ROOT/tools"
B="$T/wt2/tools"; mkdir -p "$B/delivery"
cp "$A/devlock.sh" "$A/boxlock.sh" "$B/"; cp "$A/delivery/lockrun.sh" "$B/delivery/"
pass=0 fail=0
ok() { pass=$((pass+1)); echo "ok   $1"; }
ko() { fail=$((fail+1)); echo "FAIL $1"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (got '$2' want '$3')"; fi; }
waitfile() { for _ in $(seq 100); do [ -e "$1" ] && return 0; sleep 0.05; done; return 1; }

# 1 contention across worktrees, wait=0 → 75
"$A/devlock.sh" sh -c "touch $T/h1; sleep 2" </dev/null & H=$!
waitfile "$T/h1"
IPADCC_LOCK_WAIT=0 "$B/devlock.sh" true </dev/null 2>/dev/null; check "busy device lock from other worktree exits 75" $? 75
# box lock is independent
IPADCC_LOCK_WAIT=0 "$B/boxlock.sh" true </dev/null; check "box lock independent of device lock" $? 0
# 2 waiter acquires after release, in order
t0=$(date +%s)
IPADCC_LOCK_WAIT=10 "$B/devlock.sh" true </dev/null 2>/dev/null; st=$?
t1=$(date +%s); wait $H
check "waiter acquires after holder releases" $st 0
[ $((t1-t0)) -ge 1 ] && ok "waiter actually blocked" || ko "waiter did not block"
# 3 wait timeout
"$A/boxlock.sh" sh -c "touch $T/h2; sleep 3" </dev/null & H=$!
waitfile "$T/h2"
IPADCC_LOCK_WAIT=1 "$B/boxlock.sh" true </dev/null 2>/dev/null; check "wait timeout exits 75" $? 75
wait $H
# 4 exit status propagation
"$A/boxlock.sh" sh -c 'exit 3' </dev/null; check "exit status propagated" $? 3
"$A/boxlock.sh" /nonexistent/cmd </dev/null 2>/dev/null; check "missing command → 127" $? 127
# 5 TERM to wrapper forwarded, lock released
"$A/devlock.sh" sh -c "trap 'touch $T/gotterm; exit 143' TERM; touch $T/h3; while :; do sleep 0.1; done" </dev/null & W=$!
waitfile "$T/h3"; kill -TERM $W; wait $W; st=$?
check "TERM forwarded, status 143" $st 143
[ -e "$T/gotterm" ] && ok "child saw TERM" || ko "child did not see TERM"
IPADCC_LOCK_WAIT=0 "$A/devlock.sh" true </dev/null; check "lock free after TERM" $? 0
# 6 INT forwarded (non-tty: child must not ignore INT)
# (job control so the wrapper does not inherit an ignored SIGINT from this non-interactive shell)
set -m; "$A/devlock.sh" sh -c "touch $T/h4; sleep 30" </dev/null & W=$!; set +m
waitfile "$T/h4"; kill -INT $W; wait $W; st=$?
check "INT forwarded, status 130" $st 130
IPADCC_LOCK_WAIT=0 "$A/devlock.sh" true </dev/null; check "lock free after INT" $? 0
# 7 SIGKILL wrapper: child keeps lock until it exits
"$A/devlock.sh" sh -c "touch $T/h5; sleep 2" </dev/null & W=$!
waitfile "$T/h5"; kill -KILL $W; wait $W 2>/dev/null
IPADCC_LOCK_WAIT=0 "$B/devlock.sh" true </dev/null 2>/dev/null; check "orphaned child still holds lock" $? 75
IPADCC_LOCK_WAIT=10 "$B/devlock.sh" true </dev/null 2>/dev/null; check "lock released when orphan exits" $? 0
# 8 nesting refused (same and cross kind)
"$A/boxlock.sh" "$A/boxlock.sh" true </dev/null 2>/dev/null; check "nested same lock refused 70" $? 70
"$A/boxlock.sh" "$A/devlock.sh" true </dev/null 2>/dev/null; check "device inside box refused 70" $? 70
"$A/boxlock.sh" sh -c 'test "$IPADCC_LOCK_HELD" = box' </dev/null; check "child sees IPADCC_LOCK_HELD=box" $? 0
# 9 inode preserved, private modes
i1=$(stat -c %i "$HOME/.cache/ipadcc-device.lock")
"$A/devlock.sh" true </dev/null
i2=$(stat -c %i "$HOME/.cache/ipadcc-device.lock")
check "lock inode never replaced" "$i1" "$i2"
check "lock file mode 600" "$(stat -c %a "$HOME/.cache/ipadcc-device.lock")" 600
check "cache dir created 700" "$(stat -c %a "$HOME/.cache")" 700
grep -q "kind=device cmd=true" "$HOME/.cache/ipadcc-device.lock" && ok "holder note written" || ko "holder note"
# 10 pipelines through the wrapper keep the child's status under pipefail
( set -o pipefail; "$A/boxlock.sh" sh -c 'echo x; exit 4' </dev/null | cat >/dev/null ); check "pipefail sees child failure" $? 4
# 11 tty mode runs in foreground (script(1) provides a pty)
if command -v script >/dev/null; then
  out=$(script -qec "$A/devlock.sh sh -c 'test -t 0 && exit 9'" /dev/null </dev/null 2>/dev/null); st=$?
  check "tty child keeps terminal and status" $st 9
fi
echo "pass=$pass fail=$fail"
[ $fail -eq 0 ]
