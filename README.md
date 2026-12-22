# ipadcc

A port of [Claude Code](https://code.claude.com/docs) to jailbroken iPads with an A9X chip.

Anthropic ships Claude Code for macOS as an arm64 binary compiled for the M1. The A9X implements an older revision of the architecture (ARMv8.0) and crashes on many of its instructions. ipadcc downloads the official macOS release, rewrites the unsupported instructions, supplies the macOS functions that are missing on iOS, and builds a `.deb` that runs natively on the iPad.

<p align="center"><img src="docs/ipad.jpg" width="420" alt="Claude Code running in a terminal on a 2016 iPad Pro, with the floating microphone button on the right"></p>

Unofficial, and not affiliated with Anthropic. This repository does not contain any Claude Code binaries.

## Features

- The regular Claude Code interface, running locally in a terminal
- Voice input through `/voice`, with a floating microphone button
- Screen control: Claude can see the screen, tap, swipe and type in other apps
- An optional border around the screen while a chosen computer is connected over SSH

## Compatibility

| | |
|---|---|
| Device | iPad Pro 9.7" (iPad6,4) |
| iOS | 16.7.16 |
| Jailbreak | Dopamine (rootless) |
| Terminal | NewTerm 3 |
| Claude Code | 2.1.353, 2.1.354 |

This is the only setup I have tested. Other A9X iPads may work, but voice and screen control use private iOS 16 APIs and are unlikely to work on other major versions.

## Building

You need a Linux machine with Python 3.12, about 2 GB of free disk space, and [Theos](https://theos.dev/docs/installation-linux) with `iPhoneOS16.5.sdk` from [theos/sdks](https://github.com/theos/sdks).

```sh
git clone https://github.com/cagdaskemik/ipadcc.git
cd ipadcc
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

tools/doctor            # checks for missing dependencies
tools/port.sh 2.1.354   # writes the package to dist/
```

The build takes around 20 minutes. Versions other than the ones listed above can be built too, but are untested. If Theos is not in `~/theos`, set `IPADCC_THEOS_BIN` and `IPADCC_SDK`.

To try a build without installing it, run it over SSH from a temporary directory on the iPad:

```sh
export IPADCC_HOST=<ipad address> IPADCC_KEY=~/.ssh/<key>
tools/devtest.sh dist/<package>.deb
```

## Installation

Install `ripgrep`, `git`, `bash` and `tmux` on the iPad, copy the package over, and quit any running Claude Code sessions. Then, as root:

```sh
dpkg -i <package>.deb
```

Start Claude Code as `mobile` and sign in with `/login`:

```sh
tmux new claude
```

The microphone button only works inside tmux. Everything else also works without it.

Updates are installed the same way, since the built-in updater is disabled. To uninstall, run `dpkg -r dev.kemik.claude-code`. Your settings are kept, and so is your login, which remains in the keychain even if you remove the jailbreak. Run `/logout` in Claude Code first if you want it gone.

Packages built before the login moved to the keychain kept it in `~/.claude/.keychain`. It is moved the first time Claude Code needs it. If you go back to such a package, sign in again.

## Usage

Voice is enabled by default. Tap the microphone button to start recording and tap it again to insert the text. The button can be dragged anywhere on the screen.

Screen control is disabled by default. Turn it on with `ipadcu on` and start a new session. An orange frame is shown while Claude is using the screen. Press both volume buttons at once to stop it.

| Command | |
|---|---|
| `ipadcu status` | Show the current state |
| `ipadcu on`, `ipadcu off` | Enable or disable screen control |
| `ipadcu button off` | Hide the microphone button |
| `ipadcu autosend on` | Send the message as soon as you stop talking |
| `ipadcu gold server <ip> <name>` | Show a border while this computer is connected |
| `ipadcu gold server none` | Disable the border |

Run these outside Claude Code. See [docs/COMPUTER_USE.md](docs/COMPUTER_USE.md) for details.

## Security

Claude Code runs without a sandbox on a jailbroken device, so it has access to far more than an App Store app would. The login token is stored in the iOS keychain and stays on this device. On a jailbroken iPad this only helps so much: root can read the keychain, and any process running as the same user can ask for the token through the helper that Claude Code uses.

With screen control enabled, Claude can operate any app you are signed in to, and content on the screen may influence what it does. It will not type into password fields or control NewTerm, but you should still keep an eye on it.

Voice recordings are sent to Anthropic for transcription.

## How it works

The build scans the binary for instructions the A9X does not support and replaces them with ARMv8.0 equivalents. Most replacements are longer than the original, so they are placed in unused space in the file and reached with a jump. About 2,000 instructions are left in place. Those are trapped and emulated at runtime by a small library, which also provides the missing macOS functions.

Voice and screen control are separate programs in `cu/` and do not modify Claude Code.

[docs/DESIGN.md](docs/DESIGN.md) covers the patching process in depth, and [docs/FORMATS.md](docs/FORMATS.md) describes the intermediate files.

## Known issues

- The microphone button has not been tested in landscape or after a respring.
- Screen control was last tested on the device with an earlier build.
- Split View is untested.
- The login in the keychain has not been tested after a restart or with a locked iPad yet.
- MCP servers distributed as macOS binaries do not run. Script-based servers do.

## Tests

```sh
python3 tests/run.py
```

The tests need gcc but no iPad. See [CONTRIBUTING.md](CONTRIBUTING.md) for the rest.

## License

[MIT](LICENSE), for the code in this repository. Claude Code is the property of Anthropic and subject to [its own terms](https://code.claude.com/docs/en/legal-and-compliance). Packages you build contain Anthropic's software, so please do not redistribute them.
