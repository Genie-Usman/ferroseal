class Ferroseal < Formula
  desc "Post-quantum streaming file and archive encryption CLI (.epkg)"
  homepage "https://genie-usman.github.io/ferroseal/"
  version "0.2.1"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/Genie-Usman/ferroseal/releases/download/v0.2.1/ferroseal-v0.2.1-aarch64-apple-darwin.tar.gz"
      sha256 "0c1521e0e23723a952695a6eb85fe41ecbe504b09a0d05457e16549cd2f722c7"
    end

    on_intel do
      url "https://github.com/Genie-Usman/ferroseal/releases/download/v0.2.1/ferroseal-v0.2.1-x86_64-apple-darwin.tar.gz"
      sha256 "5c62163112d180af0597a8d224abec4ffbe70954f2f6f8dcbbd0f800977a8b4d"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Genie-Usman/ferroseal/releases/download/v0.2.1/ferroseal-v0.2.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "d1409a189cd75fc77b330a19e42b8365ae4ca9e9f91bed0308cf01b59076c2e8"
    end
  end

  def install
    bin.install "ferroseal"
    (libexec/"sfx-stubs").install "ferroseal-sfx" if File.exist?("ferroseal-sfx")
    (libexec/"sfx-stubs").install "ferroseal-sfx-gui" if File.exist?("ferroseal-sfx-gui")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ferroseal --version")
  end
end
