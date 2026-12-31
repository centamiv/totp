# totp

Your two-factor authentication codes, in the terminal.

`totp` is a small CLI written in Rust that shows TOTP codes ([RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)) in a live table and copies them to the clipboard. It reads the secrets from a text file on your computer and never connects to the network.

![totp showing the codes of three sample accounts](docs/table.svg)

## Features

- Live table with a countdown: green, then yellow in the last 10 seconds and red in the last 5.
- Copy a code to the clipboard with a single key.
- Add an account from a QR code image, an `otpauth://` URI or a Google Authenticator export.
- SHA1, SHA256 and SHA512, codes of 6 to 10 digits, configurable period.

`totp` is developed and used on macOS. Linux and Windows builds are provided too, but have had less use.

## Installation

Download the archive for your system from the [latest release](../../releases/latest). `<version>` is the release tag, such as `v0.1.0`.

| System | File |
| --- | --- |
| macOS, Apple Silicon | `totp-<version>-aarch64-apple-darwin.tar.gz` |
| Linux, x64 | `totp-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Windows, x64 | `totp-<version>-x86_64-pc-windows-msvc.zip` |

Extract it: inside is a folder with the `totp` program (`totp.exe` on Windows). Open a terminal in that folder and run it (on macOS, read [the security warning](#macos-security-warning) first):

```bash
./totp
```

On Windows, in PowerShell, use `.\totp.exe`.

To run it as `totp` from any folder, move it to a folder in your `PATH`. On macOS and Linux:

```bash
sudo mkdir -p /usr/local/bin && sudo mv totp /usr/local/bin/
```

The `SHA256SUMS` file in the release lets you check the download.

### macOS security warning

The macOS binaries are not signed, so macOS blocks a copy downloaded with a browser. To allow it, run this in the extracted folder:

```bash
xattr -d com.apple.quarantine totp
```

You can also try to run it once, then choose **Open Anyway** in System Settings > Privacy & Security.

## Getting started

When you turn on two-factor authentication on a website, take a screenshot of the QR code and pass it to `totp`:

```bash
totp --add ~/Desktop/qr.png
```

`totp` saves the account and prints the current code, which you enter on the website to confirm the setup.

![Adding an account with totp --add](docs/add.svg)

Then run it without arguments:

```bash
totp
```

The image contains the secret: delete it after importing.

## Usage

```text
totp [options] [FILE.ini]
totp --add <IMAGE | 'otpauth://...'> [FILE.ini]
```

| Option | Effect |
| --- | --- |
| `-1`, `--once` | Print the table once and exit. This is the default when the output is not a terminal. |
| `--add X` | Add the accounts read from an image or a URI. |
| `-h`, `--help` | Show the help. |

Without `FILE.ini`, `totp` uses `~/.config/totp/totp.ini` (`~` is your user folder, also on Windows).

### Keys

| Key | Action |
| --- | --- |
| `↑` `↓` or `k` `j` | Select a row |
| `g` / `G` (or `Home` / `End`) | Jump to the first or last row |
| `Enter`, `c`, `space` | Copy the selected code |
| `1` - `9` | Copy the code of that row |
| `q`, `Esc`, `Ctrl-C` | Quit |

A copied code stays in the clipboard until you copy something else.

## Adding accounts

`--add` accepts:

- **A PNG or JPEG image** with a QR code, either a full screenshot or a crop.
- **An `otpauth://totp/...` URI**, in quotes.
- **A Google Authenticator export** (QR code or `otpauth-migration://` URI), which can hold several accounts. If the export is split across several QR codes, add them one at a time.

```bash
totp --add 'otpauth://totp/Example:jane@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example'
```

A URI typed on the command line contains the secret and may stay in your shell history. Use the image when you can.

New entries are appended to the file, leaving comments and formatting untouched. A secret that is already there is not added again. HOTP accounts are not supported.

## Configuration file

The file is in INI format, with one section per account. You can also edit it by hand.

```ini
; The secrets in this example are fake.
[GitHub]
user = jane.doe@example.com
secret = JBSWY3DPEHPK3PXP

[AWS production]
issuer = Amazon Web Services
user = jane
secret = GEZDGNBVGY3TQOJQ
digits = 6
period = 30
algorithm = SHA1
```

| Key | Required | Default | Notes |
| --- | --- | --- | --- |
| `secret` | yes | | Base32. Spaces, dashes and lowercase are accepted. |
| `issuer` | no | section name | |
| `user` | no | empty | `username`, `account` and `login` also work. |
| `digits` | no | `6` | 6 to 10. |
| `period` | no | `30` | Seconds each code is valid. |
| `algorithm` | no | `SHA1` | `SHA1`, `SHA256` or `SHA512`. `algo` also works. |

Comments go on their own line, not after a value. An entry with a mistake shows up in the table as an error; in the interactive view, select it to read why.

## Security

- **Secrets are stored in plain text.** Anyone who can read the file can generate your codes. Keep it out of repositories and shared folders.
- Protect the file with `chmod 600`. Files created by `totp` already have these permissions, and `totp` warns you if they are looser.
- Keep the recovery codes each website gives you: you need them if you lose the file.

```bash
chmod 600 ~/.config/totp/totp.ini
```

## Development

To build and install from source you need [Rust](https://rustup.rs) 1.88 or later. From the project folder:

```bash
cargo install --path .
```

This installs the `totp` command in `~/.cargo/bin`, which must be in your `PATH`.

To work on the code:

```bash
cargo build
cargo test
cargo clippy
```

The tests use only fake secrets and temporary files.
