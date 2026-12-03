# bks — Best Kept Secret

A terminal password manager for macOS. Your passwords live in **one GPG-encrypted file**; you unlock it with **Touch ID** or your GPG passphrase, find entries with **fuzzy search**, copy with **Enter**, and it **locks when your screen locks**.

```sh
brew trust --cask zurlys/tap/bks   # Homebrew 7 and later: allow this one cask from outside Homebrew
brew install --cask zurlys/tap/bks
bks init
```

Signed and notarized for Apple silicon and Intel; needs GnuPG ([GPG Suite](https://gpgtools.org) or `brew install gnupg pinentry-mac`). Other ways to install: [below](#install).

```
┌ bks ─────────────────────────────────────────────── 🔓 unlocked · idle lock 4:12 ┐
│ > jane corp█                                                              3/1834 │
├───────────────────────────────────┬──────────────────────────────────────────────┤
│▌GitLab (work)                     │ GitLab (work)                      #work #git│
│▌jane.doe@corp.example             │                                              │
│ Grafana prod                      │  username  jane.doe@corp.example             │
│ admin                             │  password  ••••••••••••                      │
│                                   │  one-time  482 913  ▰▰▰▰▰▰▱▱▱▱ 19s           │
├───────────────────────────────────┴──────────────────────────────────────────────┤
│ ✓ password copied (this Mac only) · clipboard clears in 27s                      │
└──────────────────────────────────────────────────────────────────────────────────┘
```

## Why

- **No server, no account, no subscription.** The vault is a file, in iCloud Drive by default; keep it anywhere else if you like. Several vaults (personal, work) are fine.
- **Readable without bks, forever.** `gpg -d vault.gpg` gives you plain JSON. If this project disappears, your passwords don't.
- **Built for people who live in a terminal**, and small enough to read: a Go CLI/TUI plus a ~250-line Swift helper for the macOS bits.

## Features

- **Two ways in, one file.** The vault is an OpenPGP message that opens with your GPG key *or* with a random 256-bit secret that the Mac's **Secure Enclave** releases only after **Touch ID**.
- **Locks itself** on screen lock, screensaver, sleep, user switch, idle (5 min) and after 8 h — by restarting the process, so nothing decrypted stays in memory.
- **Fuzzy search** over titles, usernames, URL hosts, tags and custom fields (never secret ones): `jane doe corp` finds `jane.doe@corp.example`; accents don't matter; `#work` searches tags. Secrets are never searched.
- **One-time codes (TOTP)** shown live with a countdown; copy the current code with `ctrl-o`.
- **A careful clipboard.** Copies stay on this Mac (no Universal Clipboard), are marked so clipboard-history tools skip them, and are cleared after 30 s — only if nothing else was copied since. When you need a value on your iPhone, press `ctrl-t` first: that one copy goes through Universal Clipboard.
- **Editing in the UI** with password history (earlier passwords stay viewable and copyable), a generator (random characters or EFF diceware words), and delete with confirmation.
- **Several Macs.** Edits from different Macs are merged; an older file arriving through sync cannot roll anything back; conflict copies from iCloud, Syncthing and Dropbox are merged and removed.
- **1Password import** from a `.1pux` export, with a dry run that never shows secrets.

## Requirements

- macOS with Touch ID (Apple Silicon or a Touch ID keyboard) — without it, bks works with the GPG passphrase only.
- [GnuPG](https://gnupg.org): tested with [GPG Suite](https://gpgtools.org) (GnuPG 2.2.41). Homebrew's `gnupg` (2.4) is exercised by CI; use the same GnuPG on every Mac that shares a vault.
- To build: Go 1.27+ and the Xcode command-line tools (`xcode-select --install`, for `swiftc`).

## Install

### With Homebrew

```sh
brew trust --cask zurlys/tap/bks   # Homebrew 7 and later: allow this one cask from outside Homebrew
brew install --cask zurlys/tap/bks     # install
brew upgrade --cask bks                # later: a new version
brew uninstall --cask bks              # remove the program (your vaults and settings stay)
```

It installs the signed, notarized release for your Mac (Apple silicon or Intel). GnuPG comes separately: [GPG Suite](https://gpgtools.org), or `brew install gnupg pinentry-mac`.

### A release

Download an archive from [Releases](https://github.com/Zurlys/bks/releases): `darwin_arm64` for Apple silicon, `darwin_universal` for Apple silicon and Intel; each release's notes give the exact commands to download, verify (checksum and GitHub build provenance) and install it.

### From source

```sh
git clone https://github.com/Zurlys/bks.git
cd bks
make install        # builds bks and its helper bks-mac, copies both to ~/.local/bin
                    # (another directory on your PATH: make install PREFIX=/usr/local)
```

Keep `bks` and `bks-mac` together: bks only trusts the helper built next to it.

## Quick start

```sh
brew trust --cask zurlys/tap/bks && brew install --cask zurlys/tap/bks
bks init            # pick one of your GPG keys (or create one), see what to back up, enable Touch ID
bks                 # open the UI: type to search, enter copies the password
```

From scripts or the shell:

```sh
bks add --title "GitHub" --user me --url https://github.com --tag dev --generate 24
bks add --title "Bank" --user me --otp          # asks for the OTP secret, hidden
bks get github                                   # prints the password
bks get -f user github
bks otp github                                   # current one-time code
bks ls '#dev'
bks gen --words 6                                # e.g. chest-siesta-announcer-sneeze-speech-barn
bks import 1password ~/export.1pux --dry-run     # then without --dry-run
```

Secrets are never taken as command-line arguments (they would end up in shell history and `ps`): passwords are generated, prompted without echo, or read from stdin (`--password-stdin`, `--otp-stdin`).

The [guide](GUIDE.md) ([on the website](https://zurlys.github.io/bks/guide.html)) covers everything day to day: finding and copying entries, adding and editing them, tags, one-time codes and every keyboard shortcut.

## Files

| Path | What | Sync it? |
|---|---|---|
| `iCloud Drive/bks/<name>/vault.gpg` (chosen at `bks init`; `bks vault list` shows where each vault is) | a vault | yes: in iCloud Drive it reaches your other Macs |
| `~/.config/bks/vaults.json` | which vaults this Mac knows, the default | no |
| `~/.local/state/bks/v/<name>/` | this Mac only: Touch ID key blob, the vault's pinned fingerprint, last good copy, a dated copy of the vault for each of the last 30 days it changed (`history/`), a public-key-only GnuPG home | **never** |

## Backups and recovery

Keep these **offline** (not on the Mac, not in iCloud):

1. An export of your GPG secret key — `gpg --armor --export-secret-keys <fingerprint>`.
2. Its passphrase, written down and stored apart from that export.
3. The key's revocation certificate.
4. Copies of `vault.gpg` (it is encrypted; normal backups are fine). iCloud Drive keeps it on your other Macs, but that is sync, not history.

Touch ID is tied to one Mac's Secure Enclave, so it is **not** a backup. With 1 and 2 you can always recover, even without bks:

```sh
gpg -d vault.gpg | jq .
```

With GnuPG 2.5, `gpg -d` first asks for "the passphrase for decryption": that is the vault's Touch ID secret, which you don't know. Type anything there; gpg then asks for your key's passphrase. (bks itself never shows that prompt.)

To add a second way in (a backup key, a YubiKey): `bks recipients add <fingerprint>`.

### When something goes wrong

| What happened | What to do |
|---|---|
| **A new Mac** | Install GnuPG (GPG Suite) and bks, import your key backup (`gpg --import secret-key.asc`), and wait until iCloud Drive shows the `bks` folder. Run `bks init`: it lists the vaults in iCloud Drive and offers to add each one, unlocking it once with your GPG key and asking you to trust it, then offers Touch ID. |
| **A lost or broken Mac** | The vault is in iCloud Drive: your other Macs keep working, and a new Mac is set up as above. If the key's passphrase may have been seen, make a new key, `bks recipients add <new key>`, then `bks recipients remove <old key>`. |
| **Touch ID stopped working** (fingerprints changed) | bks asks for the GPG passphrase instead. Afterwards: `bks touchid enroll`. |
| **You forgot the GPG passphrase** | While Touch ID still works: make a new key, `bks recipients add <new key>` (Touch ID unlocks), then `bks recipients remove <old key>`. Without Touch ID and the passphrase the vault cannot be opened: that is the point. bks asks for the passphrase every 30 days so this does not happen. |
| **Your key expired** | bks says so when it starts and prints two `gpg --quick-set-expire` commands. Run them, start bks again. |
| **bks says the vault is "forged"** | Its unlock secret is not the one this Mac trusts: unless you changed the vault on another Mac, someone replaced the file. Set it aside and put this Mac's last good copy back with the `mv … && cp …` line the message prints. Only if the secret really was changed on another Mac more than three times while this Mac was away: delete the `device.json` the message names, unlock with GPG, check every key the trust question lists (answer no to any you don't know), then `bks touchid enroll`. |
| **The vault file was deleted** | bks opens this Mac's last good copy, read-only. Put it back: `cp ~/.local/state/bks/v/<name>/last-good.gpg "<vault path>"` (`bks vault list` shows the path). |
| **You need an older version** (undo a change) | This Mac keeps the vault as it was at the start of each of the last 30 days it changed: `~/.local/state/bks/v/<name>/history/<date>.gpg`. Copy one out of the way and open the copy: `bks -v /path/to/copy.gpg`. It asks to trust it, shows the old entries, and leaves your vault alone. A backup copy works the same way. |
| **The vault cannot be read** (offline, not downloaded) | bks opens the last good copy read-only and says so. Go online, or open the folder in Finder so iCloud downloads it. |
| **bks is gone** | `gpg -d vault.gpg \| jq .` with your key shows everything. |

## Limitations

- macOS only for Touch ID, screen-lock detection and the private clipboard; the rest is portable Go but untested elsewhere.
- No file attachments, no browser autofill, no phone app. For the few logins you need on a phone, Apple Passwords (iCloud Keychain) is a good companion.
- Not independently audited. Read [SECURITY.md](SECURITY.md) for the threat model and design.

## Development

```sh
make test      # builds both binaries and runs all tests
make site      # rebuilds docs/guide.html from GUIDE.md
```

How releases are made: [RELEASING.md](RELEASING.md). Changes: [CHANGELOG.md](CHANGELOG.md). Planned: [TODO.md](TODO.md).

Tests use throwaway GnuPG homes (never your keyring), a fake pinentry, and a private pasteboard (never your clipboard).

## License

[MIT](LICENSE). The passphrase word list is the [EFF Large Wordlist](https://www.eff.org/dice) (CC BY 3.0 US).
