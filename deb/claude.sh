#!/var/jb/bin/sh
# Starts the patched Claude Code that belongs to this script. The prefix comes from the script's own path, so that
# tools/devtest.sh can run an unpacked deb. Started through a symlink, it uses the installed one.
prefix=${0%/bin/claude}
[ -x "$prefix/libexec/claude-code/claude" ] || prefix=/var/jb/usr
export DISABLE_AUTOUPDATER=1
export USE_BUILTIN_RIPGREP=0
export SHELL="${CLAUDE_SHELL:-/var/jb/usr/bin/bash}"
export HOME="${HOME:-/var/jb/var/mobile}"
export TMPDIR="${TMPDIR:-/var/tmp}"
# libexec/claude-code/bin has `security`, which replaces the macOS keychain command, and the recorder for /voice (`rec`,
# `sox`). Only Claude Code should see them.
export PATH="$prefix/libexec/claude-code/bin:/var/jb/usr/local/bin:/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:${PATH:-/usr/bin:/bin}"
export TERM="${TERM:-xterm-256color}"
# Fallback if JIT crashes: CLAUDE_NOJIT=1 claude ...
if [ -n "${CLAUDE_NOJIT:-}" ]; then
  export BUN_JSC_useJIT=0
fi
# Reports this session to the keeper, which shows the microphone button. exec keeps the process id. A copy that runs
# without being installed does not report itself.
if [ "$prefix" = /var/jb/usr ] && [ -t 0 ] && [ -t 1 ]; then
  (ipadcu join $$ < /dev/null > /dev/null 2>&1 &)
fi
exec "$prefix/libexec/claude-code/claude" "$@"
