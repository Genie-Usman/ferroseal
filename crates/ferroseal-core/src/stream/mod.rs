//! Streaming encryption and decryption pipelines.

#[cfg(feature = "async-stream")]
pub mod async_stream;
#[cfg(feature = "parallel")]
pub mod parallel_stream;
pub mod sync_stream;
pub mod verify;

#[cfg(feature = "async-stream")]
pub use async_stream::{AsyncDecryptor, AsyncEncryptor};
#[cfg(feature = "parallel")]
pub use parallel_stream::{ParallelConfig, ParallelStreamEncryptor};
pub use sync_stream::{SyncDecryptor, SyncEncryptor};
#[cfg(feature = "parallel")]
pub use verify::ParallelStreamVerifier;
pub use verify::{SyncVerifier, VerificationReport};
