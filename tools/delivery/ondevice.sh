#!/bin/sh
# Runs on the iPad, started by tools/devtest.sh with TREE (the unpacked deb), BIN (sampler, harness, vectors) and
# LOGIN (yes|no) set. It only collects: every step leaves its output and one line "name begin end status" in
# steps.txt. tools/delivery/accept.py decides what passed.
# Claude runs with an empty scratch HOME, so the owner's settings are not touched. Only "login" uses the real
# one, and keeps nothing but the yes/no answer.
set -u
umask 077
O=$PWD
CLAUDE=$TREE/var/jb/usr/bin/claude
IPADCU=$TREE/var/jb/usr/bin/ipadcu
LIB=$TREE/var/jb/usr/libexec/claude-code/bin
SECURITY=$LIB/security
SH=${SH:-/var/jb/bin/sh}
CRASHLOGS=${CRASHLOGS:-/var/mobile/Library/Logs/CrashReporter}
SCRATCH=$O/home
mkdir -p "$SCRATCH/w"
: > started

step() { # NAME COMMAND...
  name=$1; shift; begin=$(date +%s)
  ( "$@" ) > "$name.out" 2> "$name.err" < /dev/null; status=$?  # a subshell: steps change directory and HOME
  echo "$name $begin $(date +%s) $status" >> steps.txt
}
hashes() { cd "$TREE" && find . -type f | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f" || exit 1; done; }
# Claude is a #! script, and iOS refuses (EPERM) to start one from a program signed like the sampler. A shell can.
sampled() { "$BIN/ipadcc-sample" -o "$O/$name.sample" "$@" -- "$SH" "$CLAUDE" $claude_args; }
scratch() { HOME=$SCRATCH; export HOME; cd "$SCRATCH/w" && "$@"; }
# The keychain is the same for every HOME. With CLAUDE_CONFIG_DIR, Claude keeps the login in an item of its own.
signed_out() { CLAUDE_CONFIG_DIR=$SCRATCH; export CLAUDE_CONFIG_DIR; scratch "$@"; }
tui() {
  cd "$SCRATCH/w" || return 1
  # Without this the first screen is onboarding or the folder trust question, not the prompt.
  printf '{"hasCompletedOnboarding":true,"theme":"dark","projects":{"%s":{"hasTrustDialogAccepted":true},"%s":{"hasTrustDialogAccepted":true}}}\n' \
    "$(pwd -P)" "$PWD" > "$SCRATCH/.claude.json"
  # The mark is the input prompt: U+276F and a no-break space. Menus use U+276F too, but without that space.
  # IPADCC_TTYFIX=0: the shim replaces both characters for NewTerm.
  IPADCC_TTYFIX=0 IPADCC_STATS=$O/tui.stats signed_out sampled -t "${TUI_CAP:-60}" -P -x "$(printf '\342\235\257\302\240')" -i "${IDLE:-10}" -r 100x30 -k '\e\e/exit\r'
}
keychain() { # a made-up secret through the same calls Claude Code makes
  item='-a acceptance -s "Claude Code-write-check"'
  printf 'add-generic-password -U %s -X "7b2261223a317d"\n' "$item" | "$SECURITY" -i || return 1
  [ "$("$SECURITY" find-generic-password -a acceptance -w -s 'Claude Code-write-check')" = '{"a":1}' ] || return 2
  "$SECURITY" delete-generic-password -a acceptance -s 'Claude Code-write-check' > /dev/null || return 3
  "$SECURITY" find-generic-password -a acceptance -w -s 'Claude Code-write-check' 2> /dev/null; [ $? -eq 44 ] || return 4
  # The same as a file of an older release: hex of account, 0x1f, service
  old=$SCRATCH/.claude/.keychain; mkdir -p "$old"
  printf '{"a":2}' > "$old/616363657074616e63651f436c6175646520436f64652d77726974652d636865636b"
  [ "$("$SECURITY" find-generic-password -a acceptance -w -s 'Claude Code-write-check')" = '{"a":2}' ] || return 5
  "$SECURITY" delete-generic-password -a acceptance -s 'Claude Code-write-check' > /dev/null || return 6
  [ ! -e "$old" ] || return 7
  echo roundtrip moved
}
recorder() { "$LIB/rec" --version && "$LIB/sox" --version; }  # what Claude Code asks before /voice; no microphone
flat() { tr -d ' \n' < "$1"; echo; }
voice() { # the settings of the microphone button on made-up ones, and back
  mkdir -p "$SCRATCH/.claude"; s=$SCRATCH/.claude/settings.json; k=$SCRATCH/.claude/keybindings.json
  echo '{"model":"m","voice":{"enabled":false,"mode":"tap"}}' > "$s"
  "$IPADCU" setup || return 1
  flat "$s"; flat "$k"
  "$IPADCU" unsetup || return 2
  flat "$s"
  rm "$s"; ls -A "$SCRATCH/.claude" | grep -v '^backups$'; return 0
}
server() { # one conversation with the MCP server. The list of apps is the owner's business: only whether there was one is kept
  answer=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_apps","arguments":{}}}' | "$IPADCU" mcp)
  tools=$(printf '%s\n' "$answer" | grep -o '"inputSchema"' | wc -l | tr -d ' ')
  case $answer in
    *'Screen control is off'*) echo "tools=$tools refused" ;;
    *'"isError":false'*) echo "tools=$tools works" ;;
    *) echo unreadable; return 1 ;;
  esac
}
control() { # off, on, off, for the scratch HOME only. Nothing is tapped and the screen is not looked at
  server && "$IPADCU" on > /dev/null && server && "$IPADCU" off > /dev/null && server
}
login_state() { # the full answer names the account, so only the one field leaves this function
  answer=$("$CLAUDE" auth status 2> /dev/null)
  case $answer in
    *'"loggedIn": true'*) echo loggedIn=true ;;
    *'"loggedIn": false'*) echo loggedIn=false ;;
    *) echo unreadable; return 1 ;;
  esac
}
owner_login() { # with the login still in the files of an older release, this build would move it away from that release
  if [ -n "$(ls -A "$HOME/.claude/.keychain" 2> /dev/null)" ]; then echo loggedIn=not-moved-yet; else login_state; fi
}
fresh_login() { # the owner signs in to an empty HOME; only whether a new item appeared is kept
  home=$O/loginhome; launcher=$HOME/claude-login-test
  mkdir "$home" || return 1
  CLAUDE_CONFIG_DIR=$home; export CLAUDE_CONFIG_DIR
  # Not before it is certain that the owner's own login is another item
  [ "$(login_state)" = loggedIn=false ] || { echo "store=shared"; rm -rf -- "${O:?}/loginhome"; return 1; }
  item="Claude Code-credentials-$(printf %s "$home" | sha256sum | cut -c1-8)"; account=${USER:-$(id -un)}
  printf '%s\n' "HOME='$home' CLAUDE_CONFIG_DIR='$home' '$CLAUDE'; : > '$O/login.closed'" > "$launcher"
  : > login.opened
  status=1; left=${LOGIN_WAIT:-600}
  while [ "$left" -gt 0 ]; do
    "$SECURITY" find-generic-password -a "$account" -s "$item" > /dev/null 2>&1 && { status=0; break; }
    [ -e login.closed ] && break
    sleep 2; left=$((left - 2))
  done
  if [ $status -eq 0 ]; then echo "store=keychain"; else echo "store=none"; fi
  # Claude may still write until it exits, so wait for that before removing the login.
  while [ ! -e login.closed ] && [ "$left" -gt 0 ]; do sleep 2; left=$((left - 2)); done
  [ -n "$(find "$home" -name '.credentials.json*' -o -name .keychain)" ] && echo plaintext-fallback
  HOME=$home "$CLAUDE" auth logout > /dev/null 2>&1
  "$SECURITY" delete-generic-password -a "$account" -s "$item" > /dev/null 2>&1
  rm -rf -- "${O:?}/loginhome" "$launcher"
  return $status
}

step files hashes
claude_args=--version
step version scratch sampled -t 30
claude_args=--help
step help scratch sampled -t 30
claude_args=
step keychain scratch keychain
step recorder scratch recorder
step voice scratch voice
step control scratch control
step nologin signed_out login_state
step login owner_login
step tui tui
step semantic-selftest "$BIN/semantic" "$BIN/selftest.jsonl" trap
step semantic-trap "$BIN/semantic-trap" "$BIN/vectors.jsonl" trap
step semantic-static "$BIN/semantic-trap" "$BIN/vectors.jsonl" static
[ "$LOGIN" = yes ] && step fresh-login fresh_login
sleep "${CRASH_WAIT:-5}"  # crash reports are written a few seconds late
crashes() { [ -d "$CRASHLOGS" ] && find "$CRASHLOGS" -maxdepth 1 -newer "$O/started" \( -name 'claude*' -o -name 'semantic*' -o -name 'security*' -o -name 'ipadcc*' -o -name 'ipadcu*' -o -name 'rec-*' -o -name 'sox*' \); }
step crashes crashes
rm -rf -- "${O:?}/home"
tar cf evidence.tar.tmp steps.txt ./*.out ./*.err ./*.sample $(ls tui.stats 2> /dev/null) && mv evidence.tar.tmp evidence.tar
