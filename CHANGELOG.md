# Changelog

All notable changes to bks. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/): before 1.0.0 anything may change, but every release can still read vaults written by earlier ones.

## [Unreleased]

## [1.1.0] - 2026-12-03

Send a password, username or one-time code to your iPhone when you need it there; everything else still stays on this Mac. Vaults and their format are unchanged. Upgrade with `brew upgrade --cask bks`.

### Added

- `ctrl-t` sends one copy to your iPhone through Universal Clipboard: `ctrl-t` `enter` the password, `ctrl-t` `u` the username, `ctrl-t` `o` the one-time code, and in an entry's fields `ctrl-t` `enter` the selected field. Any other key after `ctrl-t` cancels; every other copy still stays on this Mac.

## [1.0.2] - 2026-12-02

Security fixes from an audit; vaults and their format are unchanged. Upgrade with `brew upgrade --cask bks`.

### Security

- A vault's unlock secret is checked against this Mac's pin before anything else in the file is read. A file planted in the sync folder is now refused as forged, instead of first claiming to come from a newer bks or showing text of its own in an error.
- Text from vaults, imports, file names and gpg is shown with control characters made visible (`^[`, `<U+202E>`), so it cannot drive the terminal: no escape sequences, window titles or clipboard writes from an entry, a recipient label or a planted file name.
- When a vault is refused as forged, bks first says how to put this Mac's last good copy back; trusting the file anew comes last, with what to check.
- The trust and rotation questions show each recipient's own key (user ID and subkey from the key, not the vault's label) and whether it is your key, in your keyring, or unknown. A rotation also lists recipients added or removed since this Mac's copy, and trusting a file that this Mac's last good copy does not match warns first.
- Entries and deletions dated more than a day in the future, from a wrong clock or a crafted copy, are re-dated to now: they could otherwise outrank every later edit, and editing such an entry made saving fail. bks also warns when a copy from before the last unlock-secret change altered entries.
- Release workflow: the signing job uses no Go build cache and never runs what it builds. The built binaries are checked in a job without secrets, the release publishes exactly the archives the signing job reported, and the Homebrew tap is updated in a job of its own.

## [1.0.1] - 2026-11-29

bks itself is unchanged from 1.0.0: this release is about installing and upgrading it with Homebrew.

### Changed

- The release workflow updates the Homebrew tap itself, so `brew upgrade --cask bks` gets a new version as soon as it is released.
- Homebrew install instructions include `brew trust --cask zurlys/tap/bks`: Homebrew 7 and later refuse casks from untrusted taps.

## [1.0.0] - 2026-11-29

The first stable release of bks: a terminal password manager for macOS that keeps your passwords in one GPG-encrypted file you can always open with plain `gpg -d`, unlocked with Touch ID day to day.

What 1.0 promises:

- Every release opens every vault an earlier one wrote. A change to the vault format will be a new major version, named first in its notes.
- Releases are signed with a Developer ID and notarized by Apple, built from the tag by GitHub Actions, and come with checksums and a build attestation you can verify.

What it is, in one list: one GPG-encrypted vault per name (iCloud Drive by default), Touch ID through the Secure Enclave, fuzzy search, one-time codes, a clipboard that stays on this Mac and clears after 30 seconds, locking on screen lock and sleep, merging between Macs that cannot roll anything back, a 1Password import, 30 days of dated copies, and written-down recovery for a new Mac, a lost Mac or an expired key.

### Added

- Homebrew: `brew install --cask zurlys/tap/bks` installs the signed release for your Mac (Apple silicon or Intel).

## [0.1.0-beta.3] - 2026-11-29

The first signed and notarized release: a copy downloaded with a browser now opens like any other Mac app download.

### Changed

- Releases are signed with a Developer ID (team `B8A4V6JY85`) and notarized by Apple. A browser-downloaded copy runs without the `xattr` step, and `codesign -dv --verbose=2 bks` shows who signed it. Touch ID keeps working without re-enrolling.

### Fixed

- The release workflow checks notarization per architecture: on a universal binary the whole-file check fails even when every architecture is notarized.

## [0.1.0-beta.2] - 2026-11-29

Everyday comfort on top of beta.1: a new Mac finds its vaults by itself, old passwords and old versions are a keypress or a copy away, and `bks get` keeps secrets out of the terminal. Same vault format as beta.1 (format 2): no migration.

### Added

- On a new Mac, `bks init` finds the vaults already in iCloud Drive and offers to add each one; if no key that opens a vault is on that Mac, it says to import the key backup first.
- The entry view lists earlier passwords (the last 5) as `previous`, with the date they were replaced: hidden, revealable and copyable.
- This Mac keeps a dated copy of the vault for each of the last 30 days it changed (`~/.local/state/bks/v/<name>/history/`), so any mistake of the last month can be undone by opening a copy.

### Changed

- `bks get` in a terminal copies the value (this Mac only, cleared after 30 s) instead of printing it into the scrollback; piped into another command it still prints.
- The single `previous.gpg` of 0.1.0-beta.1 is replaced by the dated copies and removed at the next save.

## [0.1.0-beta.1] - 2026-11-29

The first beta: what bks does is settled, and what matters now is that nothing gets lost. Recovery is written down and rehearsed, an expiring key or a fast or slow clock can no longer strand a vault, and the command set is smaller.

**One way:** the first time this version saves a vault, it writes vault format 2. Alpha versions cannot open format 2 (they say "unsupported vault format 2"), so update bks on every Mac that opens the vault. This version still reads every earlier vault.

### Added

- A recovery table in the README: a new Mac, a lost Mac, changed fingerprints, a forgotten passphrase, an expired key, a "forged" vault, a deleted vault, an older version, an unreadable vault, no bks at all.
- Passphrase drill: after 30 days of Touch ID unlocks, the UI asks for the GPG passphrase once, so it is still remembered when Touch ID cannot help; if that fails it falls back to Touch ID.
- Expiring and expired GPG keys are reported when bks starts, with the exact `gpg --quick-set-expire` commands.
- In the UI, save errors stay on screen until the next key, and warnings raised by a save (e.g. an expiring key) are shown.

### Fixed

- An expired key no longer makes the vault unsaveable for good: every unlock takes the key from your keyring when it lasts longer there, so extending it and starting bks again is enough.
- A Mac whose clock is behind no longer loses its own edits or deletions when vaults are merged.
- A Mac that missed several unlock-secret changes (rotations) while away accepts the vault after asking, instead of calling it forged; "forged" now says how to re-trust a file that is really yours.
- Vaults stay readable by GnuPG 2.2 (GPG Suite): keys bks creates no longer advertise AEAD, which made GnuPG 2.3+ write OCB packets. When you pick another such key (`bks init`, `bks recipients add`), bks prints the one-time `setpref` fix; after it, the next unlock takes the changed key. Check an existing vault with `gpg --list-packets vault.gpg`: "ocb encrypted packet" means OCB.

### Changed

- Vault format 2: the last 3 unlock secrets are kept (was 1); the synced settings are gone, as nothing could change them (idle lock 5 min, 8 h at most, clipboard 30 s).
- The copy of the vault before the last save is kept in this Mac's state (`previous.gpg`) instead of a `.bak` next to the vault; an existing `.bak` can be deleted.
- A vault from before several vaults existed gets its own state directory like every other (moved once, automatically).
- An older bks version can no longer drop data: any new field bumps the format, and the older bks refuses with "upgrade bks".

### Removed

- `bks rotate` (`bks recipients remove` already changes the unlock secret), `BKS_UNLOCK` (the Touch ID dialog's "Use GPG passphrase" does it), `BKS_CONFIG`, `BKS_STATE_DIR`, and `BKS_HELPER` outside tests.
- Duplicate spellings: `init --name` (use `bks init <name>`), `-vault`, `bks vaults`, `bks list`, `bks vault ls|mv|rm`, the field names `pass`, `p`, `u`, `username` (use `user`), and `get -f otp` (use `bks otp`).

## [0.1.0-alpha.3] - 2026-11-28

Several vaults, iCloud Drive by default, and a vault picker. Your existing vault becomes `personal` and stays where it is until you move it (`bks` offers to).

### Added

- Several vaults (personal, work, …), each with its own GPG keys, Touch ID enrolment, pin and lock. `bks` asks which to open (the last used is preselected); `-v <name>` picks one; commands without `-v` use the default vault. The vault's name is shown in the header and on the lock screen. `ctrl-v` switches to another vault: the open one is wiped (the process restarts, as for a lock) and the picker preselects the other. It never pastes into the search box, where the clipboard (often a password just copied) would show in the clear; ⌘V still pastes.
- `bks init` asks for the vault's name and place: iCloud Drive (recommended, when on), this Mac only (with a note on whether Time Machine backs it up), or a folder you choose. A vault already synced from another Mac is added instead of replaced.
- `bks vault list | move | add | rename | default | remove`. `move` copies, checks the copy byte for byte, switches, and renames the old file aside.
- On start, bks offers to move a vault that is not in iCloud Drive there, with "don't remind me again".
- The UI shows bks's version at the bottom right; `make` stamps local builds with `git describe` (e.g. `v0.1.0-alpha.2-10-g1234abc`).
- The list of vaults lives in `~/.config/bks/vaults.json`; an existing vault becomes `personal` and keeps its place and state.

### Changed

- Search also matches the short, one-line values of non-secret fields: the username or email of imported 1Password server, database and email items is now found. Secret fields, passwords and notes are still never searched.
- `BKS_VAULT` takes a vault name or a path; `BKS_STATE_DIR` applies only together with a path.
- `make install` copies `bks` and its helper `bks-mac` to `~/.local/bin` (any other place with `PREFIX=`), instead of a symlink into the source tree.
- The release workflow can sign with a Developer ID and notarize ([RELEASING.md](https://github.com/Zurlys/bks/blob/main/RELEASING.md)); until that is set up, releases are ad-hoc signed, as this one is.
- `bks` and `bks-mac` run with the hardened runtime, in releases and `make` builds: macOS ignores `DYLD_*` code injection into them and refuses debuggers.
- Before 1.0.0, alpha and beta releases are published as normal releases, so the newest one shows as Latest on the repository page.

## [0.1.0-alpha.2] - 2026-11-27

### Added

- An Apple silicon download, `bks_…_darwin_arm64.tar.gz`, next to the universal one (Apple silicon and Intel).
- Release notes end with a link to every change since the previous release.
- [TODO.md](https://github.com/Zurlys/bks/blob/main/TODO.md): what comes after macOS (Linux, BSD, more architectures).

## [0.1.0-alpha.1] - 2026-11-27

First public pre-release. Feedback and bug reports are very welcome; security issues go to [private reporting](https://github.com/Zurlys/bks/blob/main/SECURITY.md).

### Added

- A single GPG-encrypted vault file that opens with your GPG key (pinentry) or with Touch ID (a secret sealed by the Mac's Secure Enclave), and stays readable with plain `gpg -d`.
- Terminal UI: fuzzy search (any order, accents ignored, `#tags`), copy password / username / one-time code, reveal for 10 seconds, live TOTP codes, editing with password history, delete with confirmation.
- Locking on screen lock, screensaver, sleep, user switch, idle (5 min) and after 8 hours; locking restarts the process.
- A clipboard that stays on this Mac (no Universal Clipboard), is hidden from clipboard-history apps and is cleared after 30 seconds.
- Several Macs: edits are merged, older copies arriving through sync cannot roll anything back, conflict copies from iCloud, Syncthing and Dropbox are merged.
- `bks init` with a key picker or a wizard for a new GPG key and a checklist of what to back up.
- Command line: `get`, `otp`, `ls`, `add`, `gen` (characters or EFF diceware), `recipients add/remove`, `rotate`, `touchid`, `version`.
- 1Password import from `.1pux` exports, with a dry run that shows no secrets.

[Unreleased]: https://github.com/Zurlys/bks/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/Zurlys/bks/compare/v1.0.2...v1.1.0
[1.0.2]: https://github.com/Zurlys/bks/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Zurlys/bks/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Zurlys/bks/compare/v0.1.0-beta.3...v1.0.0
[0.1.0-beta.3]: https://github.com/Zurlys/bks/compare/v0.1.0-beta.2...v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/Zurlys/bks/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/Zurlys/bks/compare/v0.1.0-alpha.3...v0.1.0-beta.1
[0.1.0-alpha.3]: https://github.com/Zurlys/bks/compare/v0.1.0-alpha.2...v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/Zurlys/bks/compare/v0.1.0-alpha.1...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/Zurlys/bks/releases/tag/v0.1.0-alpha.1
