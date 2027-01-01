cask "ferroseal-desktop" do
  version "0.2.0"
  sha256 "72cb9cac7bd24be5fb12a703391b8b9fb785f99d6d4a0de61c2811f5d8c63efe"

  url "https://github.com/Genie-Usman/ferroseal/releases/download/v#{version}/FerroSeal_#{version}_aarch64.dmg"
  name "FerroSeal"
  desc "Offline post-quantum file and archive encryption desktop suite (.epkg)"
  homepage "https://genie-usman.github.io/ferroseal/"

  depends_on arch: :arm64

  app "FerroSeal.app"
end
