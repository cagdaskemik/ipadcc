#!/usr/bin/env bash
# Talk to the iPad over ssh. Must run inside tools/devlock.sh.
#   dev.sh probe                       connectivity: 10 s connect timeout, retry after 15/30/60 s, then exit 69 offline
#   dev.sh sh   USER                   run a POSIX sh script from stdin once (no retry); 255 = transport failure
#   dev.sh put  USER SRC DEST          scp one file once (exact filename, no globs)
#   dev.sh get  USER SRC DEST          scp one file back once
#   dev.sh space MIN_MB                free-space preflight on the mobile home volume (exit 73 if short)
#   dev.sh start RUNID SCRIPT [USER]   stage SCRIPT as $RUNROOT/RUNID/run.sh, launch detached (nohup), record pid
#   dev.sh status RUNID [USER]         prints: running PID | exited CODE | lost | none   (reconciles pid + run id)
#   dev.sh wait RUNID SECS [USER]      poll every 5 s, tolerate disconnects (15/30/60 backoff); exit = remote code, 124 timeout
#   dev.sh stop RUNID [USER]           TERM then KILL the runner and all its descendants (ps walk; no pkill on device)
#   dev.sh fetch RUNID LOCALDIR [USER] pull out/err/status/pid/runid (never auth material) into LOCALDIR
#   dev.sh clean RUNID [USER]          remove only $RUNROOT/RUNID, and only once it has finished
# Remote commands are fed to /var/jb/bin/sh on stdin so the login shell (zsh on root) never word-splits them.
# Default USER is mobile. RUNROOT=/var/jb/var/mobile/ipadcc-runs (/var/tmp exec of signed binaries is SIGKILLed).
set -u
HOST=${IPADCC_HOST:?set IPADCC_HOST to the iPad address}
KEY=${IPADCC_KEY:-$HOME/.ssh/id_ed25519}
RUNROOT=/var/jb/var/mobile/ipadcc-runs
SSHO=(-i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o StrictHostKeyChecking=accept-new)
die() { echo "dev: $1" >&2; exit "${2:-1}"; }
[ "${IPADCC_LOCK_HELD:-}" = device ] || die "must run under tools/devlock.sh" 70
runid_ok() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "bad run id: $1" 64; }
rsh() { local u=$1; shift; ssh "${SSHO[@]}" "$u@$HOST" 'exec /var/jb/bin/sh -s' "$@"; }

probe() {
  local d
  for d in 0 15 30 60; do
    [ "$d" -gt 0 ] && { echo "dev: offline, retry in ${d}s" >&2; sleep "$d"; }
    ssh "${SSHO[@]}" "mobile@$HOST" true </dev/null && return 0
  done
  echo "dev: device offline after 15/30/60 s backoff" >&2; return 69
}

status() { # RUNID USER
  local d="$RUNROOT/$1"
  rsh "$2" <<EOF
[ -d '$d' ] || { echo none; exit 0; }
if [ -f '$d/status' ]; then echo "exited \$(cat '$d/status')"; exit 0; fi
p=\$(cat '$d/pid' 2>/dev/null)
if [ -n "\$p" ] && kill -0 "\$p" 2>/dev/null && grep -qx '$1' '$d/runid' 2>/dev/null; then echo "running \$p"; else echo lost; fi
EOF
}

cmd=${1:-}; shift || true
case "$cmd" in
probe) probe ;;
sh) [ $# -eq 1 ] || die "usage: sh USER" 64; rsh "$1" ;;
put) [ $# -eq 3 ] || die "usage: put USER SRC DEST" 64; [ -f "$2" ] || die "no such file $2" 66
     scp -q "${SSHO[@]}" -- "$2" "$1@$HOST:$3" ;;
get) [ $# -eq 3 ] || die "usage: get USER SRC DEST" 64; scp -q "${SSHO[@]}" -- "$1@$HOST:$2" "$3" ;;
space)
  [ $# -eq 1 ] || die "usage: space MIN_MB" 64
  out=$(rsh mobile <<<'df -Pk /var/jb/var/mobile | tail -1') || exit $?
  avail=$(echo "$out" | tr -s ' ' | cut -d' ' -f4)
  [[ "$avail" =~ ^[0-9]+$ ]] || die "cannot parse df: $out" 1
  echo "device free: $((avail/1024)) MiB (need $1)"
  [ $((avail/1024)) -ge "$1" ] || exit 73 ;;
start)
  [ $# -ge 2 ] || die "usage: start RUNID SCRIPT [USER]" 64
  runid_ok "$1"; [ -f "$2" ] || die "no script $2" 66; u=${3:-mobile}
  grep -q '^IPADCC_EOF$' "$2" && die "script contains heredoc terminator" 65
  st=$(status "$1" "$u") || exit $?
  [ "$st" = none ] || die "run $1 already exists on device ($st); reconcile first" 65
  d="$RUNROOT/$1"
  rsh "$u" <<EOF || exit $?
set -e
umask 077
mkdir -p '$d'
cat > '$d/run.sh' <<'IPADCC_EOF'
$(cat "$2")
IPADCC_EOF
echo '$1' > '$d/runid'
cd '$d'
nohup /var/jb/bin/sh -c 'trap "" HUP; /var/jb/bin/sh ./run.sh >out 2>err; echo \$? > status.tmp; mv status.tmp status' </dev/null >/dev/null 2>&1 &
echo \$! > pid
echo "started \$(cat pid)"
EOF
  ;;
status) [ $# -ge 1 ] || die "usage: status RUNID" 64; runid_ok "$1"; status "$1" "${2:-mobile}" ;;
wait)
  [ $# -ge 2 ] || die "usage: wait RUNID SECS" 64; runid_ok "$1"; u=${3:-mobile}
  end=$(( $(date +%s) + $2 )); fails=0
  while :; do
    st=$(status "$1" "$u"); rc=$?
    if [ $rc -eq 255 ]; then
      fails=$((fails+1)); [ $fails -gt 3 ] && die "device offline while waiting for $1 (run may continue; reconcile with status)" 69
      dl=$((15 * (1 << (fails-1)))); echo "dev: lost contact, retry in ${dl}s" >&2; sleep $dl; continue
    fi
    fails=0
    case "$st" in
      "exited "*) echo "$st"; c=${st#exited }; [[ "$c" =~ ^[0-9]+$ ]] && exit "$c"; exit 1 ;;
      running*) ;;
      *) die "run $1 is '$st'" 65 ;;
    esac
    [ "$(date +%s)" -ge "$end" ] && { echo "dev: wait timeout ($st)" >&2; exit 124; }
    sleep 5
  done ;;
stop)
  [ $# -ge 1 ] || die "usage: stop RUNID" 64; runid_ok "$1"; u=${2:-mobile}; d="$RUNROOT/$1"
  rsh "$u" <<EOF
p=\$(cat '$d/pid' 2>/dev/null) || exit 0
grep -qx '$1' '$d/runid' || exit 0
[ -f '$d/status' ] && exit 0
kids() { ps -A -o pid= -o ppid= | while read c pp; do [ "\$pp" = "\$1" ] && { kids "\$c"; echo "\$c"; }; done; }
all="\$(kids "\$p") \$p"
for k in \$all; do kill -TERM "\$k" 2>/dev/null; done; sleep 3
for k in \$all; do kill -KILL "\$k" 2>/dev/null; done
[ -f '$d/status' ] || echo killed > '$d/status'
EOF
  ;;
fetch)
  [ $# -ge 2 ] || die "usage: fetch RUNID LOCALDIR" 64; runid_ok "$1"; u=${3:-mobile}
  mkdir -p "$2" || exit 1
  for f in out err status pid runid; do
    scp -q "${SSHO[@]}" -- "$u@$HOST:$RUNROOT/$1/$f" "$2/$f" 2>/dev/null || true
  done ;;
clean)
  [ $# -ge 1 ] || die "usage: clean RUNID" 64; runid_ok "$1"; u=${2:-mobile}; d="$RUNROOT/$1"
  rsh "$u" <<EOF
[ -d '$d' ] || exit 0
grep -qx '$1' '$d/runid' || { echo "dev: no matching runid in $d, not removing" >&2; exit 65; }
[ -f '$d/status' ] || { echo "dev: run still active, stop first" >&2; exit 65; }
find '$d' -depth -delete
EOF
  ;;
*) sed -n '2,16p' "$0"; exit 64 ;;
esac
