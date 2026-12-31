# totp

Rust CLI that shows TOTP codes (RFC 6238) in a live table and copies them to the
clipboard. Used on macOS.

## Commands

```bash
cargo build
cargo test
cargo clippy
cargo install --path .   # installs the `totp` command
```

## Layout

- `src/main.rs`: arguments, interactive table, `--once` mode, `--add` output
- `src/add.rs`: `--add`, QR code reading from images, `otpauth://` and `otpauth-migration://`
  (several accounts) URIs, writing the entries
- `src/config.rs`: reading the INI file (default `~/.config/totp/totp.ini`)
- `src/otp.rs`: HOTP/TOTP and Base32 decoding

## Secrets

- Never print, log or commit real secrets, or QR codes and URIs that contain them.
  This includes error messages.
- Tests use fake secrets and temporary files only. Do not read or change the real
  `totp.ini`.
- `--add` appends to the INI file without rewriting it, to keep comments and layout.
  New files and folders are created with permissions 600 and 700.

## Conventions

- Everything is in English: messages, help, comments and docs.
- The INI parser does not accept comments at the end of a line: put them on their own line.
