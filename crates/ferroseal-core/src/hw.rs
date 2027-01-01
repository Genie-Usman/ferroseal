//! Hardware feature detection (AES-NI / AVX2 / `ARMv8` Cryptography Extensions).
//!
//! Provides compile-time and runtime introspection of CPU cryptographic capabilities
//! to select hardware-accelerated paths or provide clean portable fallbacks.

use crate::crypto::CipherSuite;

/// Detected CPU cryptographic instruction sets and acceleration capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct HardwareFeatures {
    /// Whether Intel/AMD AES-NI instructions are supported.
    pub has_aes_ni: bool,
    /// Whether Advanced Vector Extensions 2 (AVX2) instructions are supported.
    pub has_avx2: bool,
    /// Whether Carry-Less Multiplication (PCLMULQDQ / GCM acceleration) is supported.
    pub has_pclmulqdq: bool,
    /// Whether `ARMv8` Cryptography Extensions (AES/SHA/PMULL) are supported.
    pub has_arm_crypto: bool,
}

impl HardwareFeatures {
    /// Probe the current CPU at runtime and return detected capabilities.
    #[must_use]
    pub fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self {
                has_aes_ni: is_x86_feature_detected!("aes"),
                has_avx2: is_x86_feature_detected!("avx2"),
                has_pclmulqdq: is_x86_feature_detected!("pclmulqdq"),
                has_arm_crypto: false,
            }
        }

        #[cfg(target_arch = "aarch64")]
        {
            #[cfg(target_os = "linux")]
            let has_arm_crypto = std::arch::is_aarch64_feature_detected!("aes");
            #[cfg(target_os = "macos")]
            let has_arm_crypto = true; // All Apple Silicon aarch64 chips include ARMv8 crypto
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let has_arm_crypto = false;

            Self {
                has_aes_ni: false,
                has_avx2: false,
                has_pclmulqdq: false,
                has_arm_crypto,
            }
        }

        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            Self {
                has_aes_ni: false,
                has_avx2: false,
                has_pclmulqdq: false,
                has_arm_crypto: false,
            }
        }
    }

    /// Whether hardware AES acceleration (AES-NI or `ARMv8` Crypto) is available.
    #[must_use]
    pub const fn has_hardware_aes(&self) -> bool {
        self.has_aes_ni || self.has_arm_crypto
    }

    /// Recommend the optimal default cipher suite for the current host hardware.
    #[must_use]
    pub const fn recommended_cipher(&self) -> CipherSuite {
        if self.has_hardware_aes() {
            CipherSuite::Aes256Gcm
        } else {
            CipherSuite::ChaCha20Poly1305
        }
    }

    /// Return a human-readable diagnostic description of hardware capabilities.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut features = Vec::new();
        if self.has_aes_ni {
            features.push("AES-NI");
        }
        if self.has_avx2 {
            features.push("AVX2");
        }
        if self.has_pclmulqdq {
            features.push("PCLMULQDQ");
        }
        if self.has_arm_crypto {
            features.push("ARMv8-Crypto");
        }

        if features.is_empty() {
            "Software Portable Fallback (No CPU Crypto Acceleration)".to_string()
        } else {
            format!("Hardware Accelerated: {}", features.join(", "))
        }
    }
}
