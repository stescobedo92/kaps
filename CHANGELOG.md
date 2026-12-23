# Changelog

This project follows [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-22

### Fixed

- **Decrypting returned damaged files.** 0.1.0 added 32 bytes of garbage at the start of every
  restored file. Vaults made with 0.1.0 are intact: restore them again with this version.
- **A `.salt` file in the source made the vault impossible to open.** Source files can no longer
  clash with the files kaps needs.
- Wrong passwords are reported as such, and nothing is written. The old format can only do so with
  several files.
- One damaged or foreign file in a 0.1.0 vault no longer prevents restoring the others.
- Options and behaviour that were documented but missing now exist: `--verbose`, preserved
  modification dates, and binaries for ARM64 Linux and Intel Macs.
- Release binaries no longer require the processor features of the machine that built them.

### Added

- New authenticated format: XChaCha20-Poly1305, Argon2id and an encrypted index. Modified, truncated,
  swapped, outdated or missing files are detected.
- `kaps sync`: encrypts only what changed. Interrupted updates are finished or discarded safely.
- `kaps verify`: checks a vault or file without writing anything.
- `kaps list`: shows the contents of a vault.
- `kaps rekey`: changes the password without encrypting the data again.
- `kaps keygen`, `kaps recipients` and `--recipient`: share with public keys (X25519).
- `kaps run`: runs a program with variables from an encrypted `.env` file.
- Single files, standard input and standard output.
- `--hide-names`, `--exclude`, `.kapsignore`, `--follow-links`, `--dry-run`, `--force` and `--jobs`.
- Passwords from a prompt, `KAPS_PASSWORD` or `--password-file`.
- `--json` output, `--quiet`, and different exit codes for each kind of error.
- Files are processed in parallel and in 64 KiB chunks, so size is not limited by memory.
- GitHub Action, Homebrew formula and winget manifests.

### Changed

- Vaults have a new layout: files are stored as `name.kaps`, next to `kaps.vault` and `kaps.index`.
  0.1.0 vaults can still be decrypted, but not created or updated.
- `encrypt` needs a new or empty output folder, and `decrypt` replaces files only with `--force`.
- Messages go to standard error. Standard output only carries results and data.
- Symbolic links are skipped with a warning unless `--follow-links` is used.
- Building from source needs Rust 1.89 or later.

## [0.1.0] - 2025-01-22

- First version: encrypt and decrypt folders with AES-256-CBC and PBKDF2.

[0.2.0]: https://github.com/stescobedo92/kaps/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/stescobedo92/kaps/releases/tag/v0.1.0
