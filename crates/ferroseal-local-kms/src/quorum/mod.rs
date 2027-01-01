//! Shamir's Secret Sharing ($M$-of-$N$) Quorum Key Recovery Engine.
//!
//! Provides threshold secret splitting, constant-time $\text{GF}(256)$ field arithmetic,
//! armored share encoding with integrity checksums, and container break-glass emergency recovery.

pub mod engine;
pub mod gf256;
pub mod shamir;
pub mod share;

pub use engine::{
    reconstruct_secret, split_secret, unwrap_from_header_with_shares, unwrap_from_quorum_slot,
    wrap_for_quorum,
};
pub use share::RecoveryShare;
