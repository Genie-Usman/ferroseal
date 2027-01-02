//! Package builder for constructing in-memory virtual package archives.

use crate::error::{CoreError, Result};
use crate::package::manifest::{
    validate_package_path, validate_root_name, PackageEntry, PackageManifest, PACKAGE_MAGIC,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Maximum directory nesting depth when scanning source trees.
const MAX_SCAN_DEPTH: usize = 128;

/// In-memory builder for constructing package archive streams.
#[derive(Default)]
pub struct PackageBuilder {
    root_name: String,
    files: BTreeMap<String, Vec<u8>>,
    directories: Vec<String>,
}

impl PackageBuilder {
    /// Create a new empty `PackageBuilder`.
    #[must_use]
    pub fn new(root_name: impl Into<String>) -> Self {
        Self {
            root_name: root_name.into(),
            files: BTreeMap::new(),
            directories: Vec::new(),
        }
    }

    /// Add a raw file entry into the builder.
    pub fn add_file(&mut self, path: impl Into<String>, data: Vec<u8>) {
        let norm_path = path
            .into()
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        self.files.insert(norm_path, data);
    }

    /// Add a directory path entry into the builder.
    pub fn add_dir(&mut self, path: impl Into<String>) {
        let norm_path = path
            .into()
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        if !self.directories.contains(&norm_path) {
            self.directories.push(norm_path);
        }
    }

    /// Recursively scan a source directory and package its contents into a `PackageBuilder`.
    ///
    /// Skips temporary artifacts such as `__pycache__`, `.pyc`, `.git`, `.DS_Store`, and `node_modules/.cache`.
    ///
    /// # Errors
    /// Returns `CoreError` if directory reading or file reading fails.
    pub fn build_from_dir(dir_path: &Path, custom_root_name: Option<&str>) -> Result<Vec<u8>> {
        if !dir_path.exists() || !dir_path.is_dir() {
            return Err(CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "Source directory '{}' does not exist or is not a directory",
                    dir_path.display()
                ),
            )));
        }

        let root_name = custom_root_name.map_or_else(
            || {
                dir_path.file_name().map_or_else(
                    || "package".to_string(),
                    |n| n.to_string_lossy().to_string(),
                )
            },
            ToString::to_string,
        );

        validate_root_name(&root_name)?;
        let mut builder = Self::new(&root_name);
        scan_directory_recursive(dir_path, dir_path, &root_name, &mut builder, 0)?;
        builder.finish()
    }

    /// Assemble and serialize the complete package archive bytes.
    ///
    /// # Errors
    /// Returns `CoreError` on serialization failure or unsafe paths.
    pub fn finish(self) -> Result<Vec<u8>> {
        validate_root_name(&self.root_name)?;
        let mut entries = Vec::new();
        let mut payload_bytes = Vec::new();
        let mut current_offset: u64 = 0;

        // 1. Add directories to entries
        for dir in &self.directories {
            validate_package_path(dir)?;
            let is_package = self.files.keys().any(|f| {
                f.starts_with(dir) && (f.ends_with("/__init__.py") || f.ends_with("/package.json"))
            });

            entries.push(PackageEntry {
                path: dir.clone(),
                offset: 0,
                size: 0,
                is_dir: true,
                is_package,
            });
        }

        // 2. Add files and copy data into continuous payload stream
        for (rel_path, data) in self.files {
            validate_package_path(&rel_path)?;
            let file_size = data.len() as u64;
            let is_init_py = rel_path.ends_with("/__init__.py") || rel_path == "__init__.py";

            entries.push(PackageEntry {
                path: rel_path,
                offset: current_offset,
                size: file_size,
                is_dir: false,
                is_package: is_init_py,
            });

            payload_bytes.extend_from_slice(&data);
            current_offset += file_size;
        }

        let manifest = PackageManifest::new(self.root_name, entries);
        let manifest_json = serde_json::to_vec(&manifest)
            .map_err(|e| CoreError::InvalidHeader(format!("Failed to serialize manifest: {e}")))?;

        let manifest_len = u32::try_from(manifest_json.len()).map_err(|_| {
            CoreError::InvalidHeader("Package manifest JSON exceeds maximum u32 length".into())
        })?;

        let total_size = 8 + 4 + manifest_json.len() + payload_bytes.len();
        let mut output = Vec::with_capacity(total_size);

        // Header Framing:
        // [8B Magic] [4B Manifest Len] [Manifest JSON] [Payload Stream]
        output.extend_from_slice(PACKAGE_MAGIC);
        output.extend_from_slice(&manifest_len.to_be_bytes());
        output.extend_from_slice(&manifest_json);
        output.extend_from_slice(&payload_bytes);

        Ok(output)
    }
}

fn scan_directory_recursive(
    base_dir: &Path,
    current_dir: &Path,
    root_name: &str,
    builder: &mut PackageBuilder,
    depth: usize,
) -> Result<()> {
    if depth > MAX_SCAN_DEPTH {
        return Err(CoreError::InvalidHeader(format!(
            "Package directory nesting exceeds maximum depth ({MAX_SCAN_DEPTH})"
        )));
    }

    let read_dir = std::fs::read_dir(current_dir).map_err(|e| {
        CoreError::Io(std::io::Error::new(
            e.kind(),
            format!("Failed to read dir {}: {e}", current_dir.display()),
        ))
    })?;

    for entry_res in read_dir {
        let entry = entry_res.map_err(CoreError::Io)?;
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().to_string();

        // Filter out ignored / temporary / cache entries
        if should_ignore(&file_name) {
            continue;
        }

        // Inspect DirEntry::file_type (does NOT follow symlinks) to block symlink escape & cycles
        let file_type = entry.file_type().map_err(CoreError::Io)?;
        if file_type.is_symlink() {
            tracing::warn!("Skipping symlink during package scan: {}", path.display());
            continue;
        }

        let Ok(rel) = path.strip_prefix(base_dir) else {
            continue;
        };

        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let virtual_path = if rel_str.is_empty() {
            root_name.to_string()
        } else {
            format!("{root_name}/{rel_str}")
        };

        if file_type.is_dir() {
            builder.add_dir(&virtual_path);
            scan_directory_recursive(base_dir, &path, root_name, builder, depth + 1)?;
        } else if file_type.is_file() {
            let mut file = File::open(&path).map_err(CoreError::Io)?;
            let mut data = Vec::new();
            file.read_to_end(&mut data).map_err(CoreError::Io)?;
            builder.add_file(&virtual_path, data);
        }
    }

    Ok(())
}

fn should_ignore(name: &str) -> bool {
    let ext_match = Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("pyc")
                || ext.eq_ignore_ascii_case("pyo")
                || ext.eq_ignore_ascii_case("pyd")
        });

    name == "__pycache__"
        || name == ".git"
        || name == ".svn"
        || name == ".DS_Store"
        || ext_match
        || name == "Thumbs.db"
        || name == ".pytest_cache"
        || name == ".mypy_cache"
        || name == ".tox"
        || name == ".venv"
}
