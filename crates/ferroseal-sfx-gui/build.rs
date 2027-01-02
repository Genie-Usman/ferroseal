fn main() {
    #[cfg(windows)]
    {
        let pkg_ver = env!("CARGO_PKG_VERSION");
        let win_ver = format!("{pkg_ver}.0");

        let mut res = winresource::WindowsResource::new();
        res.set("ProductName", "FerroSeal Protected Launcher");
        res.set(
            "FileDescription",
            "FerroSeal Native Self-Decrypting Executable Launcher",
        );
        res.set("CompanyName", "FerroSeal Contributors");
        res.set("LegalCopyright", "Dual-licensed under MIT OR Apache-2.0");
        res.set("ProductVersion", &win_ver);
        res.set("FileVersion", &win_ver);
        res.set_icon_with_id("assets/icon.ico", "1");
        res.set_manifest(&format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{win_ver}" processorArchitecture="*" name="FerroSeal.SFX.GUI" type="win32"/>
  <description>FerroSeal Native Self-Decrypting Executable Launcher</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
          type="win32"
          name="Microsoft.Windows.Common-Controls"
          version="6.0.0.0"
          processorArchitecture="*"
          publicKeyToken="6595b64144ccf1df"
          language="*"
      />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/PM</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>"#
        ));
        if let Err(e) = res.compile() {
            eprintln!("Warning: Failed to compile Windows resource metadata: {e}");
        }
    }
}
