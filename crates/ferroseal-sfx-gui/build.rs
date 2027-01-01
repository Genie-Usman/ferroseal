fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/unlock.slint", config)
        .expect("Failed to compile Slint SFX unlock UI");

    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set("ProductName", "FerroSeal Protected Launcher");
        res.set(
            "FileDescription",
            "FerroSeal Self-Decrypting Executable Launcher (Slint GUI)",
        );
        res.set("CompanyName", "FerroSeal Contributors");
        res.set(
            "LegalCopyright",
            "Copyright (c) 2026 FerroSeal Contributors",
        );
        res.set("ProductVersion", "0.2.1.0");
        res.set("FileVersion", "0.2.1.0");
        res.set_icon("assets/icon.ico");
        res.set_manifest(
            r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="0.2.1.0" processorArchitecture="*" name="FerroSeal.SFX.GUI" type="win32"/>
  <description>FerroSeal Self-Decrypting Executable Launcher</description>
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
</assembly>"#,
        );
        if let Err(e) = res.compile() {
            eprintln!("Warning: Failed to compile Windows resource metadata: {e}");
        }
    }
}
