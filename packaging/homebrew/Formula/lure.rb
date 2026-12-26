# Homebrew formula for SilentMesh Lure, for the tap SilentMesh-Systems/homebrew-tap (Formula/lure.rb).
# Install: brew install silentmesh-systems/tap/lure
class Lure < Formula
  include Language::Python::Virtualenv

  desc "Planted credentials that give the attacker away: alert on use, not on open"
  homepage "https://www.silentmesh.me/lure/"
  url "https://files.pythonhosted.org/packages/eb/91/45fe9e6d0619e9417d9c0f6d71fea504d38cbb89f2180af8db3ab1c0c513/silentmesh_lure-0.1.0b6.tar.gz"
  sha256 "581b10f946e4ab0c62e039358e8ba64e3b0d08389e55b09d500b395e215c8b1d"
  license any_of: ["MIT", "Apache-2.0"]

  depends_on "python@3.13"

  # Lure uses only the Python standard library, so there are no resource blocks.
  # (The optional `[ai]` extra for `lure triage` with Anthropic is not installed; local Ollama triage needs nothing.)

  def install
    virtualenv_install_with_resources
  end

  def caveats
    <<~EOS
      Lure is tested on Linux and Windows. On macOS it installs, but it is not yet a supported platform.
      Lure sends anonymous usage statistics (no IPs, hostnames or alert details).
      Turn them off with: export LURE_NO_TELEMETRY=1
      `lure update` is for pip installs; with Homebrew, upgrade with: brew upgrade lure
    EOS
  end

  test do
    ENV["LURE_NO_TELEMETRY"] = "1"
    assert_match "v#{version}", shell_output("#{bin}/lure --version")
    system bin/"lure", "generate", "--listener", "127.0.0.1", "--out", testpath/"baits"
    assert_path_exists testpath/"baits/manifest.json"
  end
end
