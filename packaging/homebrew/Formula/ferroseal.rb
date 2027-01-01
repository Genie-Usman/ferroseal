class Ferroseal < Formula
  desc "Post-quantum streaming file and archive encryption CLI (.epkg)"
  homepage "https://genie-usman.github.io/ferroseal/"
  version "0.2.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/Genie-Usman/ferroseal/releases/download/v0.2.0/ferroseal-v0.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "b5e77430e1bf8b81c8f349bff017817f2ec9a22391f2d78da60e85eab2cac0f4"
    end

    on_intel do
      url "https://github.com/Genie-Usman/ferroseal/releases/download/v0.2.0/ferroseal-v0.2.0-x86_64-apple-darwin.tar.gz"
      sha256 "843fa24f775b1bab44bf1eac950d8a74df070c7f96e5672ab73cfda68e1d4c6b"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Genie-Usman/ferroseal/releases/download/v0.2.0/ferroseal-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "b9e3c2dbdd9c769252915abb62841c84abeccb5db755d27dd48d1781addd9dae"
    end
  end

  def install
    bin.install "ferroseal"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ferroseal --version")
  end
end
