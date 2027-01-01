//! Virtual filesystem mount manager and inode directory tree.

use crate::seekable::SeekableChunkReader;
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::memory::SecretKey;
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Virtual File Entry representing a mounted `.epkg` container.
pub struct VirtualFileEntry {
    /// Original encrypted file path.
    pub source_path: PathBuf,
    /// Decrypted file size in bytes.
    pub plaintext_size: u64,
    reader: Mutex<SeekableChunkReader<File>>,
}

/// Virtual Filesystem mount manager exposing transparent decrypted `.epkg` files.
#[derive(Default)]
pub struct VirtualEpkgMount {
    mounted_files: Arc<Mutex<HashMap<String, Arc<VirtualFileEntry>>>>,
}

impl VirtualEpkgMount {
    /// Create a new virtual mount manager.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mount an `.epkg` container file as a virtual plaintext file name.
    ///
    /// # Errors
    /// Returns `CoreError` if file opening or cryptographic header decryption fails.
    pub fn mount(
        &self,
        virtual_name: impl Into<String>,
        source_path: impl AsRef<Path>,
        dek: &SecretKey,
    ) -> Result<()> {
        let path = source_path.as_ref();
        let file = File::open(path)?;
        let reader = SeekableChunkReader::new(file, dek)?;
        let plaintext_size = reader.total_plaintext_len();

        let entry = Arc::new(VirtualFileEntry {
            source_path: path.to_path_buf(),
            plaintext_size,
            reader: Mutex::new(reader),
        });

        let mut mounted = self
            .mounted_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        mounted.insert(virtual_name.into(), entry);
        Ok(())
    }

    /// Read decrypted plaintext from a mounted virtual file at `offset` into `buf`.
    ///
    /// # Errors
    /// Returns `CoreError` if virtual file not found or chunk decryption fails.
    pub fn read(&self, virtual_name: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let entry = {
            let mounted = self
                .mounted_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            mounted.get(virtual_name).cloned().ok_or_else(|| {
                CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("Virtual file '{virtual_name}' not mounted"),
                ))
            })?
        };

        let mut reader = entry
            .reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reader.read_at(offset, buf)
    }

    /// Unmount a virtual file.
    #[must_use]
    pub fn unmount(&self, virtual_name: &str) -> bool {
        let mut mounted = self
            .mounted_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        mounted.remove(virtual_name).is_some()
    }
}
