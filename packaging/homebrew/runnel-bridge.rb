# Reference Homebrew Formula for contention/homebrew-tap (Formula/runnel-bridge.rb).
# Automated releases update this via GoReleaser (.goreleaser.yaml).
class RunnelBridge < Formula
  desc "Lightweight Go companion bridge for Runnel iOS (macOS & Linux)"
  homepage "https://github.com/contention/runnel-bridge"
  version "0.1.0"

  depends_on "tmux"

  on_macos do
    on_arm do
      url "https://github.com/contention/runnel-bridge/releases/download/v#{version}/runnel-bridge_#{version}_darwin_arm64.tar.gz"
      # sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/contention/runnel-bridge/releases/download/v#{version}/runnel-bridge_#{version}_darwin_amd64.tar.gz"
      # sha256 "REPLACE_WITH_DARWIN_AMD64_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/contention/runnel-bridge/releases/download/v#{version}/runnel-bridge_#{version}_linux_arm64.tar.gz"
      # sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/contention/runnel-bridge/releases/download/v#{version}/runnel-bridge_#{version}_linux_amd64.tar.gz"
      # sha256 "REPLACE_WITH_LINUX_AMD64_SHA256"
    end
  end

  def install
    bin.install "runnel-bridge"
  end

  service do
    run [opt_bin/"runnel-bridge", "--addr", ":7681"]
    keep_alive true
    environment_variables PATH: "#{HOMEBREW_PREFIX}/bin:/usr/local/bin:/usr/bin:/bin"
    log_path var/"log/runnel-bridge.log"
    error_log_path var/"log/runnel-bridge.log"
  end

  def caveats
    <<~EOS
      Initialize your persistent token and display the pairing QR code:
        runnel-bridge init

      Start the background service:
        brew services start runnel-bridge

      Display the pairing QR code and token anytime:
        runnel-bridge pair
    EOS
  end

  test do
    assert_match "runnel-bridge", shell_output("#{bin}/runnel-bridge version")
  end
end
