//! `.epkg` container format definitions and binary serialization.

pub mod header;
pub mod proto;

pub use header::{
    find_sfx_trailer, mask_sfx_filename, sanitize_sfx_filename, unmask_sfx_filename,
    ContainerHeader, QuorumRecoverySlot, RecipientSlot, SlotType, DEFAULT_CHUNK_SIZE, EPKG_MAGIC,
    EPKG_VERSION, MAX_CHUNK_SIZE, MAX_HEADER_SIZE, MIN_CHUNK_SIZE, MIN_HEADER_SIZE, SFX_MAGIC,
    SFX_TRAILER_LEN,
};
pub use proto::{
    CipherSuiteProto, EpkgHeaderProto, KdfParametersProto, QuorumRecoverySlotProto,
    RecipientSlotProto, SlotTypeProto,
};
