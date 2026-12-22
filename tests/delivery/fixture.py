"""A stand-in for Claude Code: a tiny macOS program with the same outline, and a local npm registry that serves it."""
import base64
import hashlib
import http.server
import io
import json
import os
import subprocess
import tarfile
import threading

from tools.delivery.audit import SDK, THEOS_BIN
from tools.delivery.fetch import PKG

HAVE_THEOS = os.path.exists(f"{THEOS_BIN}/clang") and os.path.isdir(SDK)
VERSION = "9.9.9"

# libSystem as macOS has it: with the four symbols that iOS lacks.
TBD = """\
--- !tapi-tbd
tbd-version: 4
targets: [ arm64-macos ]
install-name: '/usr/lib/libSystem.B.dylib'
exports:
  - targets: [ arm64-macos ]
    symbols: [ _puts, dyld_stub_binder, ___clear_cache, _pthread_jit_write_protect_np,
               _pthread_jit_write_protect_supported_np, _posix_spawn_file_actions_addfchdir ]
...
"""
# patched() holds one instruction for each kind of repair: an atomic, FJCVTZS and an RCpc load.
SOURCE = r"""
int puts(const char *);
void __clear_cache(void *, void *);
void pthread_jit_write_protect_np(int);
int pthread_jit_write_protect_supported_np(void);
int posix_spawn_file_actions_addfchdir(void *, int);
int (*volatile say)(const char *) = puts;
const char more_than_a_page_of_text[0x8000] = {1};
__attribute__((noinline)) void patched(void) {
    __asm__ volatile(".inst 0xf8e10002\n.inst 0x1e7e0000\n.inst 0xb8bfc001" ::: "x0", "x1", "x2", "memory", "cc");
}
__attribute__((section("__TEXT2,__text"), noinline)) int far(int x) { return x * 3 + 1; }
int main(int argc, char **argv) {
    __clear_cache(argv, argv + 1);
    pthread_jit_write_protect_np(pthread_jit_write_protect_supported_np());
    posix_spawn_file_actions_addfchdir(argv, far(argc));
    patched();
    return say("ok");
}
"""


def program(d):
    """Build the program with gaps between its segments, where the port puts its stubs."""
    for name, text in (("libSystem.tbd", TBD), ("fx.c", SOURCE)):
        with open(f"{d}/{name}", "w") as f:
            f.write(text)
    at = {"__DATA_CONST": "0x100100000", "__DATA": "0x100120000", "__TEXT2": "0x100124000", "__LINKEDIT": "0x100128000"}
    subprocess.run([f"{THEOS_BIN}/clang", "-target", "arm64-apple-macos13.0", "-nostdlib", "-ffreestanding", "-O1",
                    "-o", f"{d}/claude", f"{d}/fx.c", f"{d}/libSystem.tbd", "-Wl,-fixup_chains",
                    "-Wl,-segprot,__TEXT2,rx,rx", *(f"-Wl,-segaddr,{k},{v}" for k, v in at.items())],
                   check=True, capture_output=True)
    with open(f"{d}/claude", "rb") as f:
        return f.read()


def tarball(path, claude, version=VERSION):
    with tarfile.open(path, "w:gz") as t:
        for name, data in (("claude", claude), ("package.json", json.dumps({"name": PKG, "version": version}).encode())):
            info = tarfile.TarInfo(f"package/{name}")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    with open(path, "rb") as f:
        return "sha512-" + base64.b64encode(hashlib.sha512(f.read()).digest()).decode()


class Registry(http.server.ThreadingHTTPServer):
    """Answers every lookup with one version whose integrity can be changed by the test."""

    def __init__(self, integrity):
        registry = self
        self.integrity = integrity

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"name": PKG, "version": VERSION, "dist": {
                    "tarball": "https://registry.invalid/claude.tgz", "integrity": registry.integrity}}).encode())

            def log_message(self, *args):
                pass

        super().__init__(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server_port}"
        threading.Thread(target=self.serve_forever, args=(0.02,), daemon=True).start()

    def stop(self):
        self.shutdown()
        self.server_close()
