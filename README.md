# Wallet Recovery Python CLI Toolkit — Seed, Vault & wallet.dat

A standard-library Python command line toolkit for deterministic wallet recovery tasks: locating candidate seed phrases, extracting labeled key material, decrypting vault envelopes, and checking wallet.dat passphrase candidates. Every subcommand emits JSON for scripting and automation.

## Download

| System | Format | Release |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/wallet-recovery-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/wallet-recovery-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/wallet-recovery-linux-x86_64.tar.gz) |

## What's New

<img src="screenshots/wallet-recovery-windows-803390.webp" width="550" alt="Wallet Recovery Python CLI Toolkit — Seed, Vault & wallet.dat Windows">

<img src="screenshots/wallet-recovery-linux-ab7a48.png" width="630" alt="Wallet Recovery Python CLI Toolkit — Seed, Vault & wallet.dat Linux">

<img src="screenshots/wallet-recovery-macos-fd13a3.jpg" width="590" alt="Wallet Recovery Python CLI Toolkit — Seed, Vault & wallet.dat macOS">

Version v1.0.0 introduces the unified `wallet-recovery` command with `seed`, `keys`, `vault`, and `wallet-dat` subcommands. Seed scanning accepts an optional external wordlist path, vault decryption uses an HMAC-derived stream, and all reports serialize to indented JSON.

## Output

![Wallet Recovery Python CLI Toolkit — Seed, Vault & wallet.dat verification output](screenshots/wallet-recovery-view1-3273a3.png)

Each operation returns a `RecoveryReport` with `operation`, `status`, `findings`, and `details`. Example output includes candidate phrases, extracted hexadecimal key strings, decrypted vault payloads, and wallet.dat marker checks.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for the full release history. The v1.0.0 tag adds the initial CLI, deterministic recovery engine, and unittest coverage.

## Local Build

```text
pyproject.toml
lib/walletrecovery/__init__.py
lib/walletrecovery/engine.py
bin/wallet-recovery-python.py
tests/test_engine.py
```

Run the test suite and syntax check from the repository root:

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q .
```

The CLI can be invoked directly with `python3 bin/wallet-recovery-python.py seed <path>` or through the installed `wallet-recovery-python` entry point.

## License

Released under the MIT License. See [LICENSE](LICENSE).
