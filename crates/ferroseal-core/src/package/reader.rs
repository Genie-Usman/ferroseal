//! Package archive reader for in-memory virtual module retrieval.

use crate::error::{CoreError, Result};
use crate::package::manifest::{
    validate_package_path, validate_root_name, PackageEntry, PackageManifest, PACKAGE_MAGIC,
};
use std::collections::HashSet;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// In-memory parsed virtual package archive.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PackageArchive {
    #[zeroize(skip)]
    manifest: PackageManifest,
    payload_offset: usize,
    raw_buffer: Vec<u8>,
}

impl PackageArchive {
    /// Parse an in-memory decrypted package archive from bytes.
    ///
    /// # Errors
    /// Returns `CoreError` if magic header is invalid, framing is truncated, or manifest fails to parse.
    pub fn parse(buffer: Vec<u8>) -> Result<Self> {
        if buffer.len() < 12 {
            return Err(CoreError::InvalidHeader(
                "Package archive buffer is too small to contain header".into(),
            ));
        }

        if &buffer[0..8] != PACKAGE_MAGIC {
            return Err(CoreError::InvalidHeader(
                "Invalid package archive magic bytes".into(),
            ));
        }

        let manifest_len_u32 = u32::from_be_bytes(
            buffer[8..12]
                .try_into()
                .map_err(|_| CoreError::InvalidHeader("Failed to read manifest length".into()))?,
        );
        let manifest_len = usize::try_from(manifest_len_u32).map_err(|_| {
            CoreError::InvalidHeader("Manifest length exceeds platform usize".into())
        })?;

        let manifest_end = 12usize
            .checked_add(manifest_len)
            .ok_or_else(|| CoreError::InvalidHeader("Package manifest length overflow".into()))?;
        let manifest_json = buffer
            .get(12..manifest_end)
            .ok_or_else(|| CoreError::InvalidHeader("Truncated package manifest data".into()))?;

        let manifest: PackageManifest = serde_json::from_slice(manifest_json).map_err(|e| {
            CoreError::InvalidHeader(format!("Corrupted package manifest JSON: {e}"))
        })?;

        validate_root_name(&manifest.root_name)?;
        let payload_len = buffer.len() - manifest_end;
        let mut seen_paths = HashSet::with_capacity(manifest.entries.len());
        for entry in &manifest.entries {
            validate_package_path(&entry.path)?;
            if !seen_paths.insert(entry.path.as_str()) {
                return Err(CoreError::InvalidHeader(format!(
                    "Duplicate entry path in package manifest: '{}'",
                    entry.path
                )));
            }
            if !entry.is_dir {
                let offset = usize::try_from(entry.offset).map_err(|_| {
                    CoreError::InvalidHeader(format!(
                        "Entry '{}' offset exceeds platform usize",
                        entry.path
                    ))
                })?;
                let size = usize::try_from(entry.size).map_err(|_| {
                    CoreError::InvalidHeader(format!(
                        "Entry '{}' size exceeds platform usize",
                        entry.path
                    ))
                })?;
                let end = offset.checked_add(size).ok_or_else(|| {
                    CoreError::InvalidHeader(format!("Entry '{}' bounds overflow", entry.path))
                })?;
                if end > payload_len {
                    return Err(CoreError::InvalidHeader(format!(
                        "Entry '{}' bounds exceed archive payload length",
                        entry.path
                    )));
                }
            }
        }

        Ok(Self {
            manifest,
            payload_offset: manifest_end,
            raw_buffer: buffer,
        })
    }

    /// Access the parsed package manifest.
    #[must_use]
    pub fn manifest(&self) -> &PackageManifest {
        &self.manifest
    }

    /// The root package name.
    #[must_use]
    pub fn root_name(&self) -> &str {
        &self.manifest.root_name
    }

    /// List all entries in the package.
    #[must_use]
    pub fn list_entries(&self) -> &[PackageEntry] {
        &self.manifest.entries
    }

    /// Look up an entry by relative path.
    #[must_use]
    pub fn get_entry(&self, path: &str) -> Option<&PackageEntry> {
        self.manifest.find_entry(path)
    }

    /// Read raw file bytes for an entry by relative path.
    ///
    /// # Errors
    /// Returns `CoreError` if entry not found or file bounds exceed payload stream.
    pub fn read_entry(&self, path: &str) -> Result<&[u8]> {
        let entry = self.get_entry(path).ok_or_else(|| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Entry '{path}' not found in package archive"),
            ))
        })?;

        if entry.is_dir {
            return Err(CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::IsADirectory,
                format!("Entry '{path}' is a directory, not a file"),
            )));
        }

        let entry_offset = usize::try_from(entry.offset).map_err(|_| {
            CoreError::InvalidHeader(format!("Entry '{path}' offset exceeds platform usize"))
        })?;
        let entry_size = usize::try_from(entry.size).map_err(|_| {
            CoreError::InvalidHeader(format!("Entry '{path}' size exceeds platform usize"))
        })?;

        let start = self
            .payload_offset
            .checked_add(entry_offset)
            .ok_or_else(|| {
                CoreError::InvalidHeader(format!("Entry '{path}' start offset overflow"))
            })?;
        let end = start.checked_add(entry_size).ok_or_else(|| {
            CoreError::InvalidHeader(format!("Entry '{path}' end offset overflow"))
        })?;

        self.raw_buffer.get(start..end).ok_or_else(|| {
            CoreError::InvalidHeader(format!("Entry '{path}' bounds exceed archive size"))
        })
    }

    /// Resolve and read a Python module by dot-separated specifier (e.g. "mypackage.submodule").
    ///
    /// Returns `(entry, is_package, source_bytes)`.
    ///
    /// # Errors
    /// Returns `CoreError` if module not found or corrupted.
    pub fn read_python_module(&self, module_name: &str) -> Result<(&PackageEntry, bool, &[u8])> {
        let (entry, is_pkg) = self
            .manifest
            .resolve_python_module(module_name)
            .ok_or_else(|| {
                CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("Python module '{module_name}' not found in package archive"),
                ))
            })?;

        let bytes = self.read_entry(&entry.path)?;
        Ok((entry, is_pkg, bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::manifest::PackageManifest;

    fn raw_archive_with_manifest(manifest: &PackageManifest, payload: &[u8]) -> Vec<u8> {
        let json = serde_json::to_vec(manifest).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(PACKAGE_MAGIC);
        out.extend_from_slice(&(u32::try_from(json.len()).unwrap()).to_be_bytes());
        out.extend_from_slice(&json);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn test_package_archive_rejects_zip_slip_and_duplicate_paths() {
        for bad_path in [
            "../evil.py",
            "pkg/../../etc/passwd",
            "/etc/passwd",
            "C:/Windows/evil.dll",
            "pkg\\evil.py",
            "pkg/a\0b.py",
            "pkg/./a.py",
        ] {
            let manifest = PackageManifest::new(
                "pkg",
                vec![PackageEntry {
                    path: bad_path.to_string(),
                    offset: 0,
                    size: 4,
                    is_dir: false,
                    is_package: false,
                }],
            );
            let raw = raw_archive_with_manifest(&manifest, b"test");
            assert!(
                PackageArchive::parse(raw).is_err(),
                "expected Zip-Slip path '{bad_path}' to be rejected"
            );
        }

        // Duplicate paths must also be rejected
        let dup_manifest = PackageManifest::new(
            "pkg",
            vec![
                PackageEntry {
                    path: "pkg/a.py".into(),
                    offset: 0,
                    size: 2,
                    is_dir: false,
                    is_package: false,
                },
                PackageEntry {
                    path: "pkg/a.py".into(),
                    offset: 2,
                    size: 2,
                    is_dir: false,
                    is_package: false,
                },
            ],
        );
        assert!(PackageArchive::parse(raw_archive_with_manifest(&dup_manifest, b"abcd")).is_err());
    }
}
