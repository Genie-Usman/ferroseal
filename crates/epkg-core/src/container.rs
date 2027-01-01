pub const EPKG_MAGIC: [u8; 4] = [0x45, 0x50, 0x4B, 0x47]; // "EPKG"
pub const EPKG_VERSION: u16 = 3;
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024; // 64 KB

/// Container specification constants and metadata structures.
#[derive(Debug, Clone)]
pub struct ContainerHeader {
    pub version: u16,
    pub file_id: [u8; 16],
    pub base_iv: [u8; 12],
    pub chunk_size: u32,
    pub wrapped_dek: Vec<u8>,
    pub header_mac: [u8; 32],
}
