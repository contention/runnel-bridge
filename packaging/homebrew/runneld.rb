# Reference Homebrew Formula for contention/homebrew-tap (Formula/runneld.rb).
# Automated releases update this via GoReleaser (.goreleaser.yaml).
class Runneld < Formula
  desc "Lightweight Go daemon for Runnel iOS (macOS & Linux)"
  homepage "https://github.com/contention/runneld"
  version "0.1.0"
  license "MIT"

  depends_on "tmux"

  on_macos do
    on_arm do
      url "https://github.com/contention/runneld/releases/download/v#{version}/runneld_#{version}_darwin_arm64.tar.gz"
      # sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/contention/runneld/releases/download/v#{version}/runneld_#{version}_darwin_amd64.tar.gz"
      # sha256 "REPLACE_WITH_DARWIN_AMD64_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/contention/runneld/releases/download/v#{version}/runneld_#{version}_linux_arm64.tar.gz"
      # sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/contention/runneld/releases/download/v#{version}/runneld_#{version}_linux_amd64.tar.gz"
      # sha256 "REPLACE_WITH_LINUX_AMD64_SHA256"
    end
  end

  def install
    bin.install "runneld"
  end

  service do
    run [opt_bin/"runneld", "--addr", ":7681"]
    keep_alive true
    environment_variables PATH: "#{HOMEBREW_PREFIX}/bin:/usr/local/bin:/usr/bin:/bin"
    log_path var/"log/runneld.log"
    error_log_path var/"log/runneld.log"
  end

  def caveats
    <<~EOS
      Initialize your persistent token and display the pairing QR code:
        runneld init

      Start the background service:
        brew services start runneld

      Display the pairing QR code and token anytime:
        runneld pair
    EOS
  end

  test do
    assert_match "runneld", shell_output("#{bin}/runneld version")
  end
end
