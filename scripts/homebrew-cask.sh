#!/bin/sh
# Print the Homebrew cask for a release, with the checksums from its
# SHA256SUMS: downloaded from the release, or a local file (the release
# workflow passes dist/SHA256SUMS). It goes to the tap
# github.com/Zurlys/homebrew-tap as Casks/bks.rb:
#   scripts/homebrew-cask.sh v1.0.0 > ../homebrew-tap/Casks/bks.rb
#   scripts/homebrew-cask.sh v1.0.0 dist/SHA256SUMS
set -eu

tag="${1:-}"
case "$tag" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "usage: $0 vMAJOR.MINOR.PATCH [SHA256SUMS]" >&2; exit 2 ;;
esac
v="${tag#v}"

if [ -n "${2:-}" ]; then
  sums=$(cat "$2")
else
  sums=$(curl -fsSL "https://github.com/Zurlys/bks/releases/download/$tag/SHA256SUMS")
fi
sum() { printf '%s\n' "$sums" | awk -v f="bks_${v}_darwin_$1.tar.gz" '$2 == f { print $1 }'; }
arm=$(sum arm64)
universal=$(sum universal)
if [ -z "$arm" ] || [ -z "$universal" ]; then
  echo "SHA256SUMS of $tag lacks the arm64 or universal archive" >&2
  exit 1
fi

cat <<CASK
cask "bks" do
  arch arm: "arm64", intel: "universal"

  version "$v"
  sha256 arm:   "$arm",
         intel: "$universal"

  url "https://github.com/Zurlys/bks/releases/download/v#{version}/bks_#{version}_darwin_#{arch}.tar.gz"
  name "bks"
  desc "Terminal password manager: one GPG-encrypted file, Touch ID, fuzzy search"
  homepage "https://zurlys.github.io/bks/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: :ventura

  # bks trusts only the bks-mac next to its real path: both stay in the
  # Caskroom, and only bks is linked onto the PATH.
  binary "bks_#{version}_darwin_#{arch}/bks"

  caveats <<~EOS
    bks needs GnuPG: GPG Suite (https://gpgtools.org) or
      brew install gnupg pinentry-mac
    Start with: bks init
  EOS
end
CASK
