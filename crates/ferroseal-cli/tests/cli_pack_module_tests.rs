use std::process::Command;
use tempfile::tempdir;

fn get_epkg_bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_ferroseal"))
}

#[test]
fn test_cli_pack_module_and_verify_flow() {
    let dir = tempdir().unwrap();
    let pkg_dir = dir.path().join("secure_analytics");
    std::fs::create_dir_all(pkg_dir.join("internal")).unwrap();

    std::fs::write(
        pkg_dir.join("__init__.py"),
        b"__version__ = '2.0.0'\nfrom .internal.engine import compute",
    )
    .unwrap();

    std::fs::write(
        pkg_dir.join("internal").join("__init__.py"),
        b"from .engine import compute",
    )
    .unwrap();

    std::fs::write(
        pkg_dir.join("internal").join("engine.py"),
        b"def compute(): return 42 * 10",
    )
    .unwrap();

    let epkg_path = dir.path().join("secure_analytics.epkg");
    let epkg_bin = get_epkg_bin();

    // 1. Run epkg pack-module
    let pack_status = Command::new(&epkg_bin)
        .arg("pack-module")
        .arg(&pkg_dir)
        .arg(&epkg_path)
        .arg("--passphrase")
        .arg("CorporateAnalyticsKey2026!")
        .arg("--compress")
        .arg("zstd")
        .status()
        .expect("epkg pack-module command failed to execute");
    assert!(pack_status.success());
    assert!(epkg_path.exists());

    // 2. Run epkg inspect
    let inspect_out = Command::new(&epkg_bin)
        .arg("inspect")
        .arg(&epkg_path)
        .output()
        .expect("epkg inspect failed");
    assert!(inspect_out.status.success());
    let inspect_str = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(inspect_str.contains("Compression            : Zstd"));

    // 3. Run epkg verify
    let verify_status = Command::new(&epkg_bin)
        .arg("verify")
        .arg(&epkg_path)
        .arg("--passphrase")
        .arg("CorporateAnalyticsKey2026!")
        .status()
        .expect("epkg verify failed");
    assert!(verify_status.success());
}
