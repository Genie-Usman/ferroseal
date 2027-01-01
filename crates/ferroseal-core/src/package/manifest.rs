//! Package manifest specification for in-memory virtual package archives.

use serde::{Deserialize, Serialize};

/// 8-byte Magic identifier for in-memory package archives.
pub const PACKAGE_MAGIC: &[u8; 8] = b"EPKGPKG1";

/// Manifest describing all files, modules, and directory structures inside the package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageManifest {
    /// Format version of the package manifest.
    pub version: u32,
    /// Root package name (e.g. "mypackage").
    pub root_name: String,
    /// List of file and directory entries inside the package.
    pub entries: Vec<PackageEntry>,
}

/// Metadata describing a single file or directory inside the package archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageEntry {
    /// Normalized relative path within the package (e.g., "mypackage/__init__.py", "mypackage/utils.py").
    pub path: String,
    /// Byte offset within the payload data section.
    pub offset: u64,
    /// Byte length of the unencrypted file data.
    pub size: u64,
    /// Whether this entry represents a directory.
    pub is_dir: bool,
    /// Whether this entry is a Python package (e.g. directory with `__init__.py` or the `__init__.py` itself).
    pub is_package: bool,
}

impl PackageManifest {
    /// Create a new `PackageManifest`.
    #[must_use]
    pub fn new(root_name: impl Into<String>, entries: Vec<PackageEntry>) -> Self {
        Self {
            version: 1,
            root_name: root_name.into(),
            entries,
        }
    }

    /// Look up an entry by its normalized path.
    #[must_use]
    pub fn find_entry(&self, path: &str) -> Option<&PackageEntry> {
        let norm = path.replace('\\', "/").trim_start_matches('/').to_string();
        self.entries.iter().find(|e| e.path == norm)
    }

    /// Resolve a Python module specifier (e.g., "mypackage.utils" or "mypackage") to its file entry.
    ///
    /// Returns `(entry, is_package)` if found.
    #[must_use]
    pub fn resolve_python_module(&self, module_name: &str) -> Option<(&PackageEntry, bool)> {
        let rel_path = module_name.replace('.', "/");

        // 1. Try package: <module>/__init__.py
        let init_path = format!("{rel_path}/__init__.py");
        if let Some(entry) = self.find_entry(&init_path) {
            return Some((entry, true));
        }

        // 2. Try single module: <module>.py
        let file_path = format!("{rel_path}.py");
        if let Some(entry) = self.find_entry(&file_path) {
            return Some((entry, false));
        }

        // 3. Try exact path match
        if let Some(entry) = self.find_entry(&rel_path) {
            return Some((entry, entry.is_package));
        }

        None
    }
}
