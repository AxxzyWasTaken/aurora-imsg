class Imsg < Formula
  desc "Pure-Rust iMessage protocol client, CLI, and protocol cookbook"
  homepage "https://github.com/ehmo/imsg"
  head "https://github.com/ehmo/imsg.git", branch: "main"
  license :cannot_represent # MITNC-1.0 (see LICENSE)

  depends_on "protobuf" => :build
  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    assert_match "imsg ", shell_output("#{bin}/imsg --version")
    assert_match "imsg doctor", shell_output("IMSG_STATE_DIR=#{testpath}/state #{bin}/imsg doctor", 1)
  end
end
