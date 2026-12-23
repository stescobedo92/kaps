#!/usr/bin/env bash
# Writes the Homebrew formula and the winget manifests of a release.
# Usage: scripts/packaging.sh 0.2.0 path/to/sha256sums.txt output-folder
set -euo pipefail
version=$1 sums=$2 out=$3
url="https://github.com/stescobedo92/kaps/releases/download/v$version"

sha() {
  local line
  line=$(grep -E "[ *]$1\$" "$sums") || { echo "no checksum for $1" >&2; exit 1; }
  echo "${line%% *}"
}
mac_arm=$(sha kaps-aarch64-apple-darwin.tar.gz)
mac_intel=$(sha kaps-x86_64-apple-darwin.tar.gz)
linux_arm=$(sha kaps-aarch64-unknown-linux-musl.tar.gz)
linux_intel=$(sha kaps-x86_64-unknown-linux-musl.tar.gz)
windows=$(sha kaps-x86_64-pc-windows-msvc.zip)

mkdir -p "$out/Formula" "$out/winget"
cat > "$out/Formula/kaps.rb" <<RUBY
class Kaps < Formula
  desc "Encrypt files and folders, keep them in sync and share them safely"
  homepage "https://stescobedo92.github.io/kaps/"
  version "$version"
  license "MIT"

  on_macos do
    on_arm do
      url "$url/kaps-aarch64-apple-darwin.tar.gz"
      sha256 "$mac_arm"
    end
    on_intel do
      url "$url/kaps-x86_64-apple-darwin.tar.gz"
      sha256 "$mac_intel"
    end
  end

  on_linux do
    on_arm do
      url "$url/kaps-aarch64-unknown-linux-musl.tar.gz"
      sha256 "$linux_arm"
    end
    on_intel do
      url "$url/kaps-x86_64-unknown-linux-musl.tar.gz"
      sha256 "$linux_intel"
    end
  end

  def install
    bin.install "kaps"
  end

  test do
    (testpath/"secret.txt").write "hello"
    ENV["KAPS_PASSWORD"] = "Homebrew-Test-1"
    system bin/"kaps", "encrypt", "-i", "secret.txt", "-o", "secret.kaps"
    assert_equal "hello", shell_output("#{bin}/kaps decrypt -i secret.kaps -o -")
  end
end
RUBY

schema=1.10.0
manifest() { # type, then the body on stdin
  printf '# yaml-language-server: $schema=https://aka.ms/winget-manifest.%s.%s.schema.json\n' "$1" "$schema"
  printf 'PackageIdentifier: stescobedo92.kaps\nPackageVersion: %s\n' "$version"
  cat
  printf 'ManifestType: %s\nManifestVersion: %s\n' "$1" "$schema"
}
manifest version > "$out/winget/stescobedo92.kaps.yaml" <<YAML
DefaultLocale: en-US
YAML
manifest installer > "$out/winget/stescobedo92.kaps.installer.yaml" <<YAML
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
- RelativeFilePath: kaps.exe
  PortableCommandAlias: kaps
Commands:
- kaps
Installers:
- Architecture: x64
  InstallerUrl: $url/kaps-x86_64-pc-windows-msvc.zip
  InstallerSha256: ${windows^^}
YAML
manifest defaultLocale > "$out/winget/stescobedo92.kaps.locale.en-US.yaml" <<YAML
PackageLocale: en-US
Publisher: Sergio Triana Escobedo
PublisherUrl: https://github.com/stescobedo92
PublisherSupportUrl: https://github.com/stescobedo92/kaps/issues
PackageName: KAPS
PackageUrl: https://stescobedo92.github.io/kaps/
License: MIT
ShortDescription: Encrypt files and folders, keep them in sync and share them safely
Moniker: kaps
Tags:
- backup
- cli
- encryption
- secrets
ReleaseNotesUrl: https://github.com/stescobedo92/kaps/releases/tag/v$version
YAML
