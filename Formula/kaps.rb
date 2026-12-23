class Kaps < Formula
  desc "Encrypt files and folders, keep them in sync and share them safely"
  homepage "https://stescobedo92.github.io/kaps/"
  version "0.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/stescobedo92/kaps/releases/download/v0.2.0/kaps-aarch64-apple-darwin.tar.gz"
      sha256 "e3c622a754d900d85de58bd11008211dc53f093d4509c037b1f36bb0af28cfd9"
    end
    on_intel do
      url "https://github.com/stescobedo92/kaps/releases/download/v0.2.0/kaps-x86_64-apple-darwin.tar.gz"
      sha256 "5d05f547215e94a14ae22c8c3bfc925c489a1c95692ac117748755c8782ff642"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/stescobedo92/kaps/releases/download/v0.2.0/kaps-aarch64-unknown-linux-musl.tar.gz"
      sha256 "ecf1cc93f29995a209c901e7bb6c31480dbea562a85be296e89f7f9d3916cb95"
    end
    on_intel do
      url "https://github.com/stescobedo92/kaps/releases/download/v0.2.0/kaps-x86_64-unknown-linux-musl.tar.gz"
      sha256 "df1b6c7693a5d54c4827aad53c11b80ee5fd68529867f249646a1c53bc7d651e"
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
