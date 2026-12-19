# Homebrew formula for sharkpipe — prebuilt macOS binaries from GitHub Releases.
#
# This is a TEMPLATE rendered by tools/gen-packaging.mjs. Do not install it from
# the sharkpipe repo: copy the rendered file to the tap repo as
#   therain2020/homebrew-sharkpipe -> Formula/sharkpipe.rb
# then `brew tap therain2020/homebrew-sharkpipe && brew install sharkpipe`.
class Sharkpipe < Formula
  desc "AI-native, headless packet analyzer for agents"
  homepage "https://github.com/therain2020/sharkpipe"
  version "{{VERSION}}"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/therain2020/sharkpipe/releases/download/v#{version}/sharkpipe-v#{version}-macos-arm64.tar.gz"
      sha256 "{{SHA256_MACOS_ARM64}}"
    end

    on_intel do
      url "https://github.com/therain2020/sharkpipe/releases/download/v#{version}/sharkpipe-v#{version}-macos-x86_64.tar.gz"
      sha256 "{{SHA256_MACOS_X86_64}}"
    end
  end

  def install
    bin.install "sharkpipe"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/sharkpipe --version")
  end
end
