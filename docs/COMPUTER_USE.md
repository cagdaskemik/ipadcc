# Voice, screen control and the gold border

These are separate programs in `cu/`, installed by the same package as Claude Code. They do not modify Claude Code and inject nothing into SpringBoard or other apps.

| | Default | Turned on by |
|---|---|---|
| Voice | on | the installation |
| Screen control | off | `ipadcu on` |
| Gold border | off | `ipadcu gold server <ip> <name>` |

## Screen control

With screen control on, Claude can tap and type in every app on the iPad, including those you are signed in to. Text on the screen may try to give it instructions. The rules below limit that risk but do not remove it.

```sh
ipadcu on         # for new Claude Code sessions
ipadcu off        # also ends it in running sessions
ipadcu status
```

`ipadcu on` adds an MCP server named `ipad` to the Claude Code user settings. It refuses to run inside Claude Code, so that Claude does not turn it on by mistake. This is not a security boundary, because Claude can run commands as the same user.

Claude Code starts `ipadcu mcp` and talks to it over stdin and stdout.

| Part | Implementation |
|---|---|
| Screenshot | `CARenderServerRenderDisplay`, one pixel per point |
| Element list | `AXElement` of each visible process, converted to the interface orientation |
| Touch | IOHID events with the registry ID of the built-in touchscreen, since iOS drops others |
| Typing | `AXElement insertText:`, which supports all of Unicode and leaves the clipboard alone |
| Stop | HID monitor on the volume buttons, in the process that sends the input |
| Orange frame | remote `CAContext` hosted by SpringBoard |

### Rules

- While screen control is off, the server refuses every call.
- Input is refused while NewTerm is visible, also in Split View. Otherwise Claude could answer its own permission prompts. Other terminal apps are not recognized.
- Input is refused while the iPad is locked or its screen is off, and in password fields.
- Only `http`, `https` and Settings URLs can be opened directly.
- Nothing is controlled unless the orange frame is visible and the volume buttons are being watched.
- One session controls the screen at a time. Control ends when Claude finishes, after 45 idle seconds, or with the session.

To stop, press both volume buttons at once. A gesture in progress is ended, and further calls are refused. To allow control again, hold both buttons for two seconds.

The accessibility automation flag is on during control and is restored afterwards, even if the server crashes. It stays on only if the server and the process that draws the frame are killed at the same moment.

## Voice

The recording is started by Claude Code's own `/voice`, which runs the `rec` command from SoX. The package supplies a small `rec`, also installed as `sox`, that records only while a red sign is on the screen. Only Claude Code has it in its `PATH`, so the real SoX can be installed as well.

The installation turns `/voice` on in hold mode and binds `voice:pushToTalk` to `meta+k`. It changes only these keys in `settings.json` and `keybindings.json`. Upgrades leave them alone, and removing the package restores the previous values.

The microphone button is an overlay above NewTerm. While it is red, it holds `meta+k` down in the active tmux pane, which is why Claude Code has to run inside tmux. If the button process dies, the key is released and Claude Code stops recording.

| Command | |
|---|---|
| `ipadcu button on`, `ipadcu button off` | Show or hide the button |
| `ipadcu button restart` | Start the button again |
| `ipadcu everywhere on` | Show the button above other apps too |
| `ipadcu autosend on` | Send the message when you stop talking |

## Gold border

```sh
ipadcu gold server 192.0.2.9 Workshop   # address, and a name for the label
ipadcu gold server none                 # off
```

A gold border with the name is shown while that computer has an SSH session on the iPad. It is matched by address, not by key. The border stays for at least two seconds and disappears a moment after the last session ends. While Claude controls the screen, the orange frame covers it and the label moves down.

The other computer can add a text to the label:

```sh
export IPADCC_HOST=<ipad address> IPADCC_KEY=~/.ssh/<key>
tools/gold.sh show "installing an update"
tools/gold.sh off
```

While a session is open, the iPad pings the other computer once a second, because iOS keeps a dead connection open for hours.

## The keeper

`ipadcc-keeper` is started by launchd and runs as `mobile`. It starts the microphone button with the first Claude Code session, ends it after the last one, and restarts it when it crashes, hangs or disappears from the screen. To detect the last case, the button checks a capture of its own area. `ipadcu status` reports whether the button is visible and, if not, the reason.

The keeper also shows the gold border. It reads the kernel's list of connections and does not touch `sshd`, its settings, keys or login shells. Neither logins nor Claude Code wait for it.

## Files

Everything is in `/var/mobile/Library/ipadcc-cu`. `actions.log` records the tools used, app names and positions, but no typed text and no screen content.
