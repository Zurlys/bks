# Releasing bks

Releases are made by pushing a version tag. The [release workflow](.github/workflows/release.yml) then tests, builds and publishes; nothing else can publish.

## Versions

[Semantic Versioning](https://semver.org/), with a `v` in the tag:

| Stage | Tag | GitHub marks it |
|---|---|---|
| early testing | `v0.1.0-alpha.1`, `v0.1.0-alpha.2`, … | latest release |
| feature-complete testing | `v0.1.0-beta.1`, … then `v0.1.0-rc.1` | latest release |
| 0.x release | `v0.1.0`, `v0.2.0`, `v0.2.1` | latest release |
| stable | `v1.0.0`, then `v1.1.0` (features), `v1.0.1` (fixes), `v2.0.0` (breaking) | latest release |
| testing after 1.0.0 | `v1.1.0-beta.1`, `v1.1.0-rc.1` | pre-release |

Alpha, beta and rc tags need the hyphen (`v0.1.0-alpha.1`, not `v0.1.0a`): Go and Homebrew only understand SemVer.

GitHub never shows a pre-release as the repository's Latest release (the Releases box on the repository page). So before 1.0.0 every release is published as a normal one and the newest is Latest; its version number already says it is an alpha. From 1.0.0 on, a tag with a hyphen is published as a pre-release, so that `v1.1.0-rc.1` cannot replace `v1.0.0` as Latest.

Promise at every version: a release can read every vault written by an earlier one.

From 1.0.0 on, a change to the vault format (which older versions then refuse to open) is a new major version (`v2.0.0`), named first in its release notes; features are minor versions and fixes patch versions.

## Cutting a release

1. Make sure `main` is green in CI.
2. In [CHANGELOG.md](CHANGELOG.md), move the `Unreleased` entries into a new section `## [X.Y.Z] - YYYY-MM-DD` and add its compare/tag links at the bottom. The release refuses to run without that section: it becomes the release notes.
3. Commit, push, and wait for CI.
4. Tag and push the tag:

   ```sh
   git tag -s v0.1.0-alpha.1 -m "bks v0.1.0-alpha.1"   # -s signs the tag with your GPG key; -a for an unsigned tag
   git push origin v0.1.0-alpha.1
   ```

   `git tag -s` signs with `user.signingkey`, or with gpg's default key when that is unset — set the key you want once per clone: `git config user.signingkey <fingerprint>`.

5. Approve it: once the tests pass, the `build` job waits for you. Open the run (Actions tab, or the link in GitHub's e-mail), choose **Review deployments**, tick `release`, **Approve and deploy**. When it is published, the release is on the [releases page](https://github.com/Zurlys/bks/releases). For a signed stable release the `tap` job then waits for a second approval the same way: it holds the tap's deploy key.

## What the release workflow does

The **test** job has no access to any signing secret:

1. Checks the tag looks like `vX.Y.Z[-pre]` and that CHANGELOG.md has a section for it.
2. Runs the full test suite.

The **build** job runs after the tests pass and you approve the `release` environment. It uses no Go cache (a cache written by another job could change what gets signed) and never runs what it builds:

1. Verifies the Go modules against `go.sum`.
2. Imports the Developer ID certificate into a temporary keychain, builds `bks` and `bks-mac` for arm64 and x86_64, stamps the version (`bks version` prints the tag), signs them with the Developer ID, the hardened runtime and a secure timestamp, deletes the keychain, and packs two archives with LICENSE, README, GUIDE and SECURITY: `bks_X.Y.Z_darwin_arm64.tar.gz` (Apple silicon) and `bks_X.Y.Z_darwin_universal.tar.gz` (Apple silicon and Intel, joined with `lipo`), plus `SHA256SUMS` for both.
3. Notarizes all four binaries in one submission, and fails unless Apple answers `Accepted` (the notarization log is printed otherwise).
4. Hands the archives to the next jobs as an artifact, and their checksums as a job output, which later jobs cannot change.

The **check** job has no secrets. It checks the archives against the build's checksums, then runs the binaries: the architectures, the version, the hardened runtime, the team's Developer ID signature with its timestamp, and that Apple knows the binaries as notarized.

The **publish** job runs nothing that was built, on a Linux runner (the build, check and test jobs need a Mac; GitHub's macOS runners are sometimes short, Linux ones seldom):

1. Checks the archives against the build's checksums again.
2. Creates a signed build-provenance attestation for the archives: anyone can run `gh attestation verify <archive> --repo Zurlys/bks` to prove it was built by this workflow from this tag.
3. Publishes the GitHub release with the archives, the checksums and the notes: the changelog section, a link to all changes since the previous release, and install steps. From 1.0.0 on, a `-` in the tag makes it a pre-release.

The **tap** job (signed stable releases only, after a second approval) updates the Homebrew tap from a fresh checkout, also on Linux; see Homebrew below.

Locally, `scripts/build-release.sh vX.Y.Z` builds the same archives signed ad-hoc (output in `dist/`, which git ignores), `scripts/check-release.sh vX.Y.Z` checks them, and `scripts/release-notes.sh X.Y.Z` prints the notes.

## If something goes wrong

- **The workflow failed before publishing:** fix it on `main`, then move the tag: `git tag -d vX && git push origin :refs/tags/vX`, re-tag, push again.
- **A job was cancelled with "The job was not acquired by Runner of type hosted":** GitHub had no runner free (it happens with macOS runners) and nothing ran. Use the run's **Re-run failed jobs**: jobs that already passed, an approved `build` included, are not run or asked for again.
- **Published, but the `tap` job failed or was rejected:** the release itself is fine. Re-run only the `tap` job (the run's **Re-run failed jobs**), or update the tap by hand (Homebrew below).
- **A bad release was published:** don't reuse its version. Delete or edit the release text if needed, fix, and release the next version.

## Signing and notarization

Releases are signed with a Developer ID Application certificate (hardened runtime, secure timestamp) and notarized by Apple, so macOS runs a downloaded copy without complaint. Nothing is stapled (a ticket cannot be attached to a bare executable): the first time a downloaded copy runs, macOS asks Apple online. Local builds (`make`, `scripts/build-release.sh`) are signed ad-hoc with the same hardened runtime. The Touch ID enrolment does not depend on the signature.

Signing is on when the `release` environment has the `APPLE_TEAM_ID` variable. Without it, the release is ad-hoc signed, the notes say it is not notarized, and the run shows a warning. With it, a missing or broken certificate or key fails the release; it never falls back to ad-hoc.

Everything signing needs lives in the `release` environment (Settings → Environments), which only serves `v*` tags and needs your approval for every run; each secret reaches only the step that uses it.

| Name | Kind | What |
|---|---|---|
| `DEVELOPER_ID_P12` | secret | the Developer ID Application certificate and its private key, as a base64 `.p12` |
| `DEVELOPER_ID_P12_PASSWORD` | secret | the `.p12` password |
| `NOTARY_KEY_P8` | secret | an App Store Connect API key (`.p8`) used for nothing but notarizing bks |
| `NOTARY_KEY_ID` | secret | its key ID |
| `NOTARY_ISSUER_ID` | secret | its issuer ID (team keys; leave it unset for an individual key) |
| `APPLE_TEAM_ID` | variable | the team ID the signature must carry |

Setting it up (once, and again when the certificate expires):

1. **Certificate.** Xcode → Settings → Accounts → your team → Manage Certificates → **+** → **Developer ID Application** (only the Account Holder can). In Keychain Access, under My Certificates, export "Developer ID Application: …" (certificate with its private key) as a `.p12` with a strong password.
2. **API key.** App Store Connect → Users and Access → Integrations → Team Keys → **+**, access **Developer**. Download the `.p8` (possible only once) and note the key ID and the issuer ID.
3. **Check the key** before the first release; a wrong role or issuer shows up here as 401/403:

   ```sh
   xcrun notarytool history --key AuthKey_XXXXXXXXXX.p8 --key-id XXXXXXXXXX --issuer <issuer-id>
   ```

4. **Store them** from a terminal (the prompts keep values out of the shell history):

   ```sh
   base64 -i DeveloperID.p12 | gh secret set DEVELOPER_ID_P12 --env release --repo Zurlys/bks
   gh secret set DEVELOPER_ID_P12_PASSWORD --env release --repo Zurlys/bks   # prompts
   gh secret set NOTARY_KEY_P8 --env release --repo Zurlys/bks < AuthKey_XXXXXXXXXX.p8
   gh secret set NOTARY_KEY_ID --env release --repo Zurlys/bks                # prompts
   gh secret set NOTARY_ISSUER_ID --env release --repo Zurlys/bks             # prompts
   gh variable set APPLE_TEAM_ID --env release --repo Zurlys/bks --body XXXXXXXXXX
   ```

5. Delete the `.p12` and `.p8` files (new ones can always be made) or keep them offline.

If any of them leaks: revoke the certificate (developer.apple.com → Certificates) and the API key (App Store Connect → Integrations), make new ones, update the secrets, and publish a new release.

## Homebrew

bks is offered through a tap, `github.com/Zurlys/homebrew-tap`, as a **cask**: it installs the signed, notarized release archive (arm64 on Apple silicon, universal on Intel), so users need neither Go nor Xcode, and Homebrew's quarantine check passes because the binaries are notarized. Only `bks` is linked onto the PATH; `bks-mac` stays next to it in the Caskroom (bks only trusts the helper beside its real path). GnuPG is deliberately not a dependency: a second `gpg` would shadow GPG Suite.

Users install with:

```sh
brew trust --cask zurlys/tap/bks     # Homebrew 7 and later refuse casks from untrusted taps
brew install --cask zurlys/tap/bks
```

**Set the tap up once:**

```sh
gh repo create Zurlys/homebrew-tap --public --description "Homebrew tap for bks"
git clone git@github.com:Zurlys/homebrew-tap.git && cd homebrew-tap && mkdir Casks
```

**For each release** the release workflow updates the tap itself, in its last job (`tap`, which waits for your approval): for a signed release without a hyphen in its tag, it writes `Casks/bks.rb` from the release's `SHA256SUMS` (`scripts/homebrew-cask.sh`) and pushes it, so `brew upgrade --cask bks` gets the new version right away. Pre-releases (`v1.1.0-rc.1`) and unsigned releases leave the tap alone.

It pushes with a **deploy key**: an SSH key that may write to `Zurlys/homebrew-tap` and nothing else, and does not expire. Its private half is the secret `TAP_DEPLOY_KEY` in the `release` environment. The workflow checks GitHub's host key against the keys GitHub publishes through its API. Set it up once, from a terminal; the private key never lands on disk outside a temporary folder:

```sh
d=$(mktemp -d) && ssh-keygen -t ed25519 -N '' -C 'bks release workflow' -f "$d/key" -q \
  && gh repo deploy-key add "$d/key.pub" --repo Zurlys/homebrew-tap --title 'bks release workflow' --allow-write \
  && gh secret set TAP_DEPLOY_KEY --env release --repo Zurlys/bks < "$d/key"; rm -rf "$d"
```

Without `TAP_DEPLOY_KEY` the step only warns, and the tap is updated by hand:

```sh
cd ~/Projects/homebrew-tap
~/Projects/bks/scripts/homebrew-cask.sh v1.0.0 > Casks/bks.rb   # checksums from the release's SHA256SUMS
git commit -am "bks 1.0.0" && git push
```

To revoke the workflow's access: delete the deploy key in the tap's Settings → Deploy keys.

### homebrew-core and homebrew-cask (the main repositories)

`brew install bks` without a tap needs bks to be accepted into Homebrew's main repositories. They take only software with public interest beyond its author ([Package Acceptance Policy](https://docs.brew.sh/Package-Acceptance-Policy)): 30 forks, 30 watchers or 75 stars, and when the author submits it, as here, 90 forks, 90 watchers or 225 stars. Also a stable version (1.0.0 qualifies), an OSI licence (MIT qualifies), and no self-update or telemetry (bks has neither). Until the repository gets there, or someone else submits it, a submission would be closed; use the tap.

When it does, the formula in [packaging/homebrew/bks.rb](packaging/homebrew/bks.rb), which builds from source (homebrew-core does not take prebuilt binaries), is the one to submit:

1. `brew tap --force homebrew/core`, then copy `packaging/homebrew/bks.rb` to `$(brew --repository homebrew/core)/Formula/b/bks.rb`, and set `url` to the release's source archive and `sha256` to `curl -sL <url> | shasum -a 256`.
2. Check it like Homebrew's CI will: `HOMEBREW_NO_INSTALL_FROM_API=1 brew install --build-from-source bks`, `brew test bks`, `brew audit --new --formula bks`, `brew style bks`.
3. Commit as `bks 1.0.0 (new formula)` on a branch of your fork of `Homebrew/homebrew-core` and open a pull request; answer the maintainers' review.
4. After that, new versions go in with `brew bump-formula-pr --url <new source archive> bks`.

Once bks is in homebrew-core, retire the tap's cask (or point it at the formula) so there is only one way to install.
