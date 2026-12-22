# Contributing

Bug reports and pull requests are welcome. For a bug on the iPad, include the model, the iOS version, the jailbreak, the Claude Code version and the output of `ipadcu status`. Remove anything private from logs first.

## Tests

```sh
pip install -r requirements.txt
python3 tests/run.py                # everything
python3 tests/run.py -j 2 server    # one group
```

Tests that need Theos are skipped without it. CI does not have Theos, so changes in `cu/`, `shim/` or `deb/` should be tested with it locally:

```sh
export IPADCC_THEOS_BIN=... IPADCC_SDK=...
cu/build.sh /tmp/cu -Werror         # compiles only voice and screen control
```

Host tests cannot show that something works on the iPad. If a change affects the package, state in the pull request whether it ran on a device, and on which one. `tools/devtest.sh` tests a package there without installing it.

## Layout

| | |
|---|---|
| `tools/` | The build: download, scan, rewrite, sign, package |
| `shim/` | The library loaded into Claude Code: emulator and missing macOS functions |
| `cu/` | Voice, screen control and the gold border |
| `deb/` | Package scripts and the `security` command |
| `tests/` | Host tests. `tests/memory/build.sh` also builds small test programs for the device |

## Supporting a new Claude Code version

Run `tools/port.sh VERSION`. It mentions that the version is not a tested one. The build stops when the new binary imports a symbol that is not in `tools/delivery/policy/imports.reviewed`. Check that iOS has the symbol, or add it to the shim, before extending the list.

Once the package works on the iPad, add the version and its npm integrity (`python3 -m tools.delivery.fetch meta VERSION`) to `TESTED` in `tools/delivery/fetch.py`, and to the table in the README.

## Style

- Comments give the reason for something that is not obvious from the code.
- C and Objective-C in `cu/src` follow `cu/.clang-format`. Python lines have at most 120 columns where possible.
- Do not commit Claude Code binaries, packages, keys or device logs.
