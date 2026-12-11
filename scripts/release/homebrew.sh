#!/bin/sh
# Generate the Homebrew formula for a release.
# Usage: homebrew.sh TAG DIST_DIR OUTPUT_FILE

set -eu

tag="$1"
dist="$2"
output="$3"

sha() {
  awk '{print $1}' "$dist/mkbox-$1.tar.gz.sha256"
}

mac_arm=$(sha aarch64-apple-darwin)
mac_intel=$(sha x86_64-apple-darwin)
linux_arm=$(sha aarch64-unknown-linux-gnu)
linux_intel=$(sha x86_64-unknown-linux-gnu)

cat > "$output" <<EOF
class Mkbox < Formula
  desc "Sandboxing for all platforms"
  homepage "https://github.com/CHE3MZ/mkbox"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/CHE3MZ/mkbox/releases/download/${tag}/mkbox-aarch64-apple-darwin.tar.gz"
      sha256 "${mac_arm}"
    else
      url "https://github.com/CHE3MZ/mkbox/releases/download/${tag}/mkbox-x86_64-apple-darwin.tar.gz"
      sha256 "${mac_intel}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/CHE3MZ/mkbox/releases/download/${tag}/mkbox-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "${linux_arm}"
    else
      url "https://github.com/CHE3MZ/mkbox/releases/download/${tag}/mkbox-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "${linux_intel}"
    end
  end

  def install
    bin.install "mkbox"
    # The Linux backend runs this helper for its seccomp and Landlock layer.
    bin.install "mkbox-linux-apply" if File.exist?("mkbox-linux-apply")
  end

  test do
    system bin/"mkbox", "--version"
  end
end
EOF