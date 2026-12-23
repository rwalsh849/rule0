# Homebrew formula template for personal tap `rwalsh849/homebrew-tap` (`Formula/rule0.rb`).
# Install once published: `brew install rwalsh849/tap/rule0`
# Update `url` and `sha256` from the GitHub Release `dist/SHA256SUMS.txt` artifact on each `vX.Y.Z` tag. # rule0-version-exempt
class Rule0 < Formula
  include Language::Python::Virtualenv

  desc "Zero-dependency Rule 0 AST/diff enforcement, test audit, PR review pack, and SDLC tooling"
  homepage "https://github.com/rwalsh849/rule0"
  url "https://github.com/rwalsh849/rule0/releases/download/v1.0.0/rule0-1.0.0.tar.gz" # rule0-version-exempt
  sha256 "<SDIST_SHA256_FROM_RELEASE_SHA256SUMS_TXT>"
  license "Apache-2.0"
  head "https://github.com/rwalsh849/rule0.git", branch: "main"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "usage:", shell_output("#{bin}/rule0-guard --help").downcase
    assert_match "usage:", shell_output("#{bin}/rule0 --help").downcase
  end
end
