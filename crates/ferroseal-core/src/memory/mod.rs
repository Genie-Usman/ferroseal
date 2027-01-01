//! Memory safety and hygiene layer.

pub mod locked;
pub mod secret;

pub use locked::PageLockedBuffer;
pub use secret::{SecretKey, ZeroizingBuffer};
