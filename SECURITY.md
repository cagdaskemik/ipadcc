# Security

Please report vulnerabilities privately through [GitHub](https://github.com/cagdaskemik/ipadcc/security/advisories/new), not in a public issue. Only the current `main` branch is supported.

Relevant here are faults in this repository: the download and its verification, the package scripts that run as root, the storage of the login token, and ways around the limits of screen control described in [docs/COMPUTER_USE.md](docs/COMPUTER_USE.md#rules).

Report vulnerabilities in Claude Code itself to Anthropic.

These are known limits and not vulnerabilities:

- Claude Code runs without a sandbox.
- The login token is in the iOS keychain. Root can read it there, and every process of the same user can get it through the bundled `security` command.
- If the keychain fails, `security` reports an error and writes no file. Claude Code has a fallback of its own, `~/.claude/.credentials.json`, which it skips when the keychain is reported as locked. `security` words its errors that way.
- The downloaded release is checked against the SHA-512 value of the npm registry. For the tested versions that value is also recorded in `tools/delivery/fetch.py`, and the build stops if it differs. For other versions the registry is trusted, and its signature is not checked.
- With screen control on, content on the screen can influence Claude.
