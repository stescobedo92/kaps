# 🔐 KAPS - Keep Assets Protected Securely

[![crates.io](https://img.shields.io/crates/v/kaps.svg)](https://crates.io/crates/kaps)
[![CI](https://github.com/stescobedo92/kaps/actions/workflows/ci.yaml/badge.svg)](https://github.com/stescobedo92/kaps/actions/workflows/ci.yaml)
![License](https://img.shields.io/badge/license-MIT-blue.svg)

Encrypt files and folders from the command line, keep encrypted backups up to date, share them
without sharing passwords, and run programs with secrets that never touch the disk.

📖 **[Documentation](https://stescobedo92.github.io/kaps/)** · **[Documentación en español](https://stescobedo92.github.io/kaps/es/)**

## 🚀 Features

- **Authenticated encryption**: XChaCha20-Poly1305 and Argon2id. Modified, swapped or missing files are detected.
- **Folders, single files and pipes**, with dates and Unix permissions preserved.
- **Incremental sync**: only what changed is encrypted again, and an interrupted sync never breaks the vault.
- **Public keys**: several people can open the same vault, each with their own key.
- **`kaps run`**: start a program with secrets from an encrypted `.env` file.
- **Hidden file names**, `.kapsignore`, dry runs, JSON output and stable exit codes.
- **One static binary** for Windows, Linux and macOS (x86_64 and ARM64).

## 📦 Installation

```bash
# With Rust 1.89 or later
cargo install kaps

# macOS and Linux with Homebrew
brew tap stescobedo92/kaps https://github.com/stescobedo92/kaps
brew install stescobedo92/kaps/kaps
```

Or download a binary from the [releases page](https://github.com/stescobedo92/kaps/releases/latest).

## 🛠 Usage

```bash
# 🔒 Encrypt a folder into a vault. The password is asked for
kaps encrypt -i ./documents -o ./vault

# 🔄 Later: encrypt only what changed
kaps sync -i ./documents -o ./vault

# ✅ Check that everything can be restored, without writing anything
kaps verify -i ./vault

# 🔓 Restore
kaps decrypt -i ./vault -o ./restored
```

```bash
# A single file, or a pipe
kaps encrypt -i report.pdf -o report.pdf.kaps
pg_dump mydb | kaps encrypt -i - -o mydb.sql.kaps

# Share without passwords
kaps keygen -o ~/.kaps.key                            # prints your public key
kaps encrypt -i ./project -o ./vault -r kaps-pub-...  # encrypt for that key
kaps decrypt -i ./vault -o ./project --identity ~/.kaps.key

# Run a program with encrypted secrets
kaps encrypt -i .env -o .env.kaps
kaps run -i .env.kaps -- npm start
```

For scripts, set `KAPS_PASSWORD` or use `--password-file`, and add `--json` to get a result that
programs can read.

## ⬆️ Coming from 0.1.0?

Version 0.1.0 encrypted correctly but had a bug when decrypting: restored files got 32 extra bytes
at the start. **Your vaults are fine**: restore them with this version and encrypt them again to get
the new format. See the [upgrade guide](https://stescobedo92.github.io/kaps/guides/upgrading/).

## 🔒 Security

Read [how it works and what it does not protect against](https://stescobedo92.github.io/kaps/reference/security/).
KAPS has not had an external audit. If you lose the password and the keys, the data cannot be recovered.
