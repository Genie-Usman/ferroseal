//! Streaming encryption and decryption pipelines.

pub mod async_stream;
pub mod parallel_stream;
pub mod sync_stream;
pub mod verify;

pub use async_stream::{AsyncDecryptor, AsyncEncryptor};
pub use parallel_stream::{ParallelConfig, ParallelStreamEncryptor};
pub use sync_stream::{SyncDecryptor, SyncEncryptor};
pub use verify::{ParallelStreamVerifier, SyncVerifier, VerificationReport};
