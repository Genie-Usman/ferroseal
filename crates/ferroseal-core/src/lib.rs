//! `ferroseal-core`: Enterprise-grade, payload-agnostic streaming encryption engine.
//!
//! # Overview
//! `ferroseal-core` implements local envelope encryption with authenticated chunk-level streaming,
//! zero network dependency, and strict memory safety guarantees.
//!
//! # Architecture
//! - [`memory`]: Memory hygiene, zeroizing buffers, and OS physical page locking.
//! - [`crypto`]: AEAD primitives (`AES-256-GCM`, `ChaCha20-Poly1305`), chunk nonce derivation, and AAD binding.
//! - [`mod@format`]: Binary `.epkg` container specification, Protocol Buffers schema, and Header-MAC integrity.
//! - [`stream`]: Synchronous and asynchronous streaming pipelines.
//! - [`hw`]: Compile-time and runtime hardware acceleration feature detection.
//!
//! # Quick Example
//! ```
//! use ferroseal_core::{
//!     CipherSuite, ContainerHeader, SecretKey, SyncDecryptor, SyncEncryptor, DEFAULT_CHUNK_SIZE,
//! };
//! use std::io::Cursor;
//!
//! let dek = SecretKey::generate();
//! let mut header = ContainerHeader::new(
//!     CipherSuite::Aes256Gcm,
//!     DEFAULT_CHUNK_SIZE,
//!     Vec::new(),
//!     [0u8; 16],
//!     64 * 1024,
//!     3,
//!     4,
//! );
//!
//! let plaintext = b"Authenticated streaming payload";
//! let mut container = Vec::new();
//! SyncEncryptor::encrypt(&mut Cursor::new(plaintext), &mut container, &dek, &mut header).unwrap();
//!
//! let mut recovered = Vec::new();
//! let (_, n) = SyncDecryptor::decrypt(&mut Cursor::new(&container), &mut recovered, &dek).unwrap();
//! assert_eq!(n, plaintext.len() as u64);
//! assert_eq!(recovered, plaintext);
//! ```

#![warn(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

#[forbid(unsafe_code)]
pub mod compress;
#[forbid(unsafe_code)]
pub mod crypto;
#[forbid(unsafe_code)]
pub mod error;
#[forbid(unsafe_code)]
pub mod fips;
#[forbid(unsafe_code)]
pub mod format;
#[forbid(unsafe_code)]
pub mod hw;
pub mod memory;
#[forbid(unsafe_code)]
pub mod package;
#[forbid(unsafe_code)]
pub mod stream;

pub use compress::{ChunkCompressor, ChunkDecompressor, CompressionAlgorithm};
pub use crypto::{derive_header_mac_key, CipherSuite};
pub use error::{CoreError, Result};
pub use format::{
    ContainerHeader, RecipientSlot, SlotType, DEFAULT_CHUNK_SIZE, EPKG_MAGIC, EPKG_VERSION,
};
pub use hw::HardwareFeatures;
pub use memory::{PageLockedBuffer, SecretKey, ZeroizingBuffer};
pub use package::{PackageArchive, PackageBuilder, PackageEntry, PackageManifest};
#[cfg(feature = "async-stream")]
pub use stream::{AsyncDecryptor, AsyncEncryptor};
#[cfg(feature = "parallel")]
pub use stream::{ParallelConfig, ParallelStreamEncryptor, ParallelStreamVerifier};
pub use stream::{SyncDecryptor, SyncEncryptor, SyncVerifier, VerificationReport};

use std::io::{Read, Write};
#[cfg(feature = "async-stream")]
use tokio::io::{AsyncRead, AsyncWrite};

/// Convenient helper to encrypt a synchronous stream into an `.epkg` container.
///
/// # Errors
/// Returns `CoreError` on I/O or cryptographic failure.
pub fn encrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    dek: &SecretKey,
    header: &mut ContainerHeader,
) -> Result<u64> {
    SyncEncryptor::encrypt(reader, writer, dek, header)
}

/// Convenient helper to decrypt an `.epkg` container from a synchronous stream.
///
/// # Errors
/// Returns `CoreError` on authentication failure or stream tampering.
pub fn decrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    dek: &SecretKey,
) -> Result<(ContainerHeader, u64)> {
    SyncDecryptor::decrypt(reader, writer, dek)
}

/// Convenient helper to verify an `.epkg` container stream without decrypting plaintext to disk.
///
/// # Errors
/// Returns `CoreError` on Header-MAC mismatch, AEAD chunk tag failure, or truncation.
pub fn verify_container_stream<R: Read>(
    reader: &mut R,
    dek: &SecretKey,
) -> Result<VerificationReport> {
    SyncVerifier::verify(reader, dek)
}

/// Convenient helper to encrypt an asynchronous stream into an `.epkg` container.
///
/// # Errors
/// Returns `CoreError` on I/O or cryptographic failure.
#[cfg(feature = "async-stream")]
pub async fn encrypt_stream_async<R, W>(
    reader: &mut R,
    writer: &mut W,
    dek: &SecretKey,
    header: &mut ContainerHeader,
) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    AsyncEncryptor::encrypt(reader, writer, dek, header).await
}

/// Convenient helper to decrypt an `.epkg` container from an asynchronous stream.
///
/// # Errors
/// Returns `CoreError` on authentication failure or stream tampering.
#[cfg(feature = "async-stream")]
pub async fn decrypt_stream_async<R, W>(
    reader: &mut R,
    writer: &mut W,
    dek: &SecretKey,
) -> Result<(ContainerHeader, u64)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    AsyncDecryptor::decrypt(reader, writer, dek).await
}
