//! Package archive reader for in-memory virtual module retrieval.

use crate::error::{CoreError, Result};
use crate::package::manifest::{PackageEntry, PackageManifest, PACKAGE_MAGIC};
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
