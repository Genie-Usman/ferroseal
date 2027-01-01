//! `ferroseal-fuse`: Transparent user-space filesystem driver and seekable random-access decryption.
//!
//! Provides zero-disk-footprint streaming decryption mapping arbitrary byte offset reads
//! directly into on-the-fly chunk decryption routines.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

pub mod seekable;
pub mod vfs;

pub use seekable::SeekableChunkReader;
pub use vfs::{VirtualEpkgMount, VirtualFileEntry};
