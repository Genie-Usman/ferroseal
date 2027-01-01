//! Info command displaying CPU hardware cryptographic acceleration status.

use colored::Colorize;
use ferroseal_core::hw::HardwareFeatures;

/// Execute the info subcommand.
pub fn execute(json_mode: bool) {
    let hw = HardwareFeatures::detect();

    if json_mode {
        let json_output = serde_json::json!({
            "hardware_acceleration": {
                "aes_ni": hw.has_aes_ni,
                "avx2": hw.has_avx2,
                "pclmulqdq": hw.has_pclmulqdq,
                "arm_crypto": hw.has_arm_crypto,
                "hardware_aes": hw.has_hardware_aes(),
            },
            "recommended_cipher": format!("{:?}", hw.recommended_cipher()),
            "summary": hw.summary(),
        });
        println!("{json_output}");
    } else {
        println!(
            "{}",
            "═══════════════════════════════════════════════════════════".dimmed()
        );
        println!(
            "  {}",
            "⚡ CPU Cryptographic Hardware Capabilities".bold().cyan()
        );
        println!(
            "{}",
            "═══════════════════════════════════════════════════════════".dimmed()
        );
        println!(
            "  {:<24} : {}",
            "AES-NI (x86_64)".bold(),
            if hw.has_aes_ni {
                "Enabled ✔".green().bold()
            } else {
                "Disabled ✖".dimmed()
            }
        );
        println!(
            "  {:<24} : {}",
            "AVX2 SIMD (x86_64)".bold(),
            if hw.has_avx2 {
                "Enabled ✔".green().bold()
            } else {
                "Disabled ✖".dimmed()
            }
        );
        println!(
            "  {:<24} : {}",
            "PCLMULQDQ (GCM Accel)".bold(),
            if hw.has_pclmulqdq {
                "Enabled ✔".green().bold()
            } else {
                "Disabled ✖".dimmed()
            }
        );
        println!(
            "  {:<24} : {}",
            "ARMv8 Cryptography Ext".bold(),
            if hw.has_arm_crypto {
                "Enabled ✔".green().bold()
            } else {
                "Disabled ✖".dimmed()
            }
        );
        println!(
            "{}",
            "───────────────────────────────────────────────────────────".dimmed()
        );
        println!(
            "  {:<24} : {:?}",
            "Recommended Default".bold(),
            hw.recommended_cipher()
        );
        println!(
            "  {:<24} : {}",
            "Hardware Status".bold(),
            hw.summary().green()
        );
        println!(
            "{}",
            "═══════════════════════════════════════════════════════════".dimmed()
        );
    }
}
