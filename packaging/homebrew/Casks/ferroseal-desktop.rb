cask "ferroseal-desktop" do
  version "0.2.1"
  sha256 "37e86b3ddbb0363907aeb7f85d192215267799c1a0b72b2e13f4b2141cb80992"

  url "https://github.com/Genie-Usman/ferroseal/releases/download/v#{version}/FerroSeal_#{version}_aarch64.dmg"
  name "FerroSeal"
  desc "Offline post-quantum file and archive encryption desktop suite (.epkg)"
  homepage "https://genie-usman.github.io/ferroseal/"

  depends_on arch: :arm64

  app "FerroSeal.app"
end
