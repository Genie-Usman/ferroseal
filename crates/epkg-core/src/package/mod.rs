//! In-memory virtual package format and import archive engine.

pub mod builder;
pub mod manifest;
pub mod reader;

pub use builder::PackageBuilder;
pub use manifest::{PackageEntry, PackageManifest, PACKAGE_MAGIC};
pub use reader::PackageArchive;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_package_builder_and_reader_roundtrip() {
        let mut builder = PackageBuilder::new("mylib");
        builder.add_dir("mylib");
        builder.add_file(
            "mylib/__init__.py",
            b"__version__ = '1.0.0'\nfrom .core import calc".to_vec(),
        );
        builder.add_file("mylib/core.py", b"def calc():\n    return 42\n".to_vec());
        builder.add_dir("mylib/data");
        builder.add_file("mylib/data/config.json", b"{\"pi\": 3.14159}".to_vec());

        let archive_bytes = builder.finish().expect("Packaging should succeed");
        assert!(archive_bytes.len() > 12);
        assert_eq!(&archive_bytes[0..8], PACKAGE_MAGIC);

        let archive = PackageArchive::parse(archive_bytes).expect("Parsing should succeed");
        assert_eq!(archive.root_name(), "mylib");
        assert_eq!(archive.list_entries().len(), 5);

        // Read specific files
        let init_bytes = archive
            .read_entry("mylib/__init__.py")
            .expect("read __init__.py");
        assert_eq!(init_bytes, b"__version__ = '1.0.0'\nfrom .core import calc");

        let config_bytes = archive
            .read_entry("mylib/data/config.json")
            .expect("read config.json");
        assert_eq!(config_bytes, b"{\"pi\": 3.14159}");

        // Python module resolution
        let (init_entry, is_pkg, init_code) =
            archive.read_python_module("mylib").expect("resolve mylib");
        assert!(is_pkg);
        assert_eq!(init_entry.path, "mylib/__init__.py");
        assert_eq!(init_code, b"__version__ = '1.0.0'\nfrom .core import calc");

        let (core_entry, is_pkg2, core_code) = archive
            .read_python_module("mylib.core")
            .expect("resolve mylib.core");
        assert!(!is_pkg2);
        assert_eq!(core_entry.path, "mylib/core.py");
        assert_eq!(core_code, b"def calc():\n    return 42\n");
    }

    #[test]
    fn test_package_corrupted_magic_fails() {
        let buffer = b"BADMAGIC\0\0\0\x02{}".to_vec();
        let res = PackageArchive::parse(buffer);
        assert!(res.is_err());
    }

    #[test]
    fn test_directory_scan_and_package() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let pkg_dir = temp_dir.path().join("sample_pkg");
        std::fs::create_dir(&pkg_dir).expect("create pkg dir");

        std::fs::write(pkg_dir.join("__init__.py"), b"val = 100").expect("write init");
        std::fs::write(pkg_dir.join("submodule.py"), b"def hello(): return 'world'")
            .expect("write sub");

        // Ignored files should not be packaged
        std::fs::write(pkg_dir.join("junk.pyc"), b"binary junk").expect("write pyc");

        let archive_bytes =
            PackageBuilder::build_from_dir(&pkg_dir, Some("sample_pkg")).expect("build from dir");
        let archive = PackageArchive::parse(archive_bytes).expect("parse archive");

        assert_eq!(archive.root_name(), "sample_pkg");
        assert!(archive.get_entry("sample_pkg/__init__.py").is_some());
        assert!(archive.get_entry("sample_pkg/submodule.py").is_some());
        assert!(archive.get_entry("sample_pkg/junk.pyc").is_none());
    }
}
