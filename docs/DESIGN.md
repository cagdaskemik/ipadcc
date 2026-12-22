# Design

This page describes how the macOS program is made to run on the iPad. Voice, screen control and the gold border are separate programs, see [COMPUTER_USE.md](COMPUTER_USE.md).

Numbers are from the build of Claude Code 2.1.354 unless noted.

## The problem

The macOS release of Claude Code is a single 340 MB Mach-O file built with Bun. It links only libSystem, libc++, libicucore and libresolv, all of which exist on iOS. iOS loads it once the platform in the header is changed, four missing symbols are supplied by a small library (the shim), and the file is signed again.

It then crashes in its first initializer. The binary targets the M1 (ARMv8.5), and the A9X implements ARMv8.0. These instructions are missing:

| Family | Example | Used for |
|---|---|---|
| LSE atomics | `ldaddal`, `casal` | locks, reference counts, allocator |
| RCpc loads | `ldapr`, `ldapur` | ordered memory reads |
| Pointer authentication | `xpaci` | stripping pointers |
| FJCVTZS | `fjcvtzs` | JavaScript double to integer |
| Others | SHA3, SHA512, CRC32, dot product, FRINT, FP16 | cryptography, simdutf, math |

## Two layers

**Emulation.** The shim installs a SIGILL handler. It decodes the instruction, does the same work with ARMv8.0 code, advances the program counter and returns. This is correct but slow: the interface alone causes 25,000 to 30,000 traps per second.

**Static rewriting.** Most instructions are therefore replaced in the file before it runs:

- *Inline*: one instruction is replaced by another. `LDAPR` becomes `LDAR`, which has stricter ordering and is always safe.
- *Stub*: the instruction becomes a branch to a short routine that does the work and branches back. Atomics become LL/SC loops.
- *Trap*: the instruction is left in place and emulated.

| | Count |
|---|---|
| Inline | 6,207 |
| Stub | 86,061 |
| Trap | 1,458 |
| Left alone because not proved to be code | 571 |

With 2.1.353, rewriting reduced the interface to 2 traps per second at 4% CPU.

## Placement of the stubs

An ARM64 branch reaches 128 MB. The section with compiled JavaScript is about 197 MB, so a single block of stubs at the end of the file cannot serve all of it. Stubs are placed in gaps between segments and in a new segment after the data. A band in the middle of the section reaches neither, so the 1,021 FJCVTZS instructions there are left to the emulator.

## Verification

- A word is replaced only if execution can reach it from a known entry point. Anything else is left alone, and the emulator handles it if it runs.
- About 47,000 words in the code sections match no valid instruction. For about 45,000 of them the build finds the code that reads them as data. None is changed.
- The decoder is compared with LLVM. The replacements are compared with QEMU and with independently written test vectors.
- A ledger records the old word, the new word and the stub of every site. After signing, the whole file is compared with the expected image, and a single unexpected byte fails the build.
- `tools/devtest.sh` runs the semantic test cases on the iPad, through the emulator and, where one exists, through the stub.

## Differences between macOS and iOS

These are handled by the shim unless noted.

- **Address space.** Bun reserves 32 GB for its heap. iOS allows this only with the extended virtual addressing entitlement, which is added when signing.
- **Blocked SIGILL.** Darwin repeats a blocked SIGILL forever, so an unknown instruction would hang the program. The shim keeps the signal unblocked.
- **Framework paths.** `fs.watch` opens CoreFoundation at its macOS path (`Versions/A/`). iOS frameworks have no such folder, so the shim tries the flat path.
- **Scripts.** Starting a `#!` script fails with EPERM. The shim starts the interpreter itself.
- **Keychain.** Claude Code stores its login through the macOS command `security`. `deb/security.c` replaces it and is visible only to Claude Code. It understands the few commands Claude Code sends and stores the items in the iOS keychain, in an access group of its own (`deb/keychain.c`, `deb/security.plist`). The items use `AfterFirstUnlockThisDeviceOnly`: a session keeps working while the iPad is locked, and the token does not move to another device with a backup. Between a restart and the first unlock it cannot be read. Files from older packages are moved in, and each is deleted only after the keychain has returned the same bytes.
- **Clipboard images.** Bun reads them through `NSPasteboard`, which iOS does not have. The shim supplies that class, backed by the helper `ipaclip`.
- **Terminal output.** NewTerm misreads some private escape sequences and draws non-breaking spaces too narrow. The shim filters both.
