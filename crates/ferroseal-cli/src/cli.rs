//! Command-line interface definitions using `clap` (v4).

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// FerroSeal — post-quantum, offline-first streaming file and archive encryption engine.
#[derive(Parser, Debug)]
#[command(name = "ferroseal")]
#[command(
    about = "FerroSeal — Post-Quantum Streaming File & Archive Encryption Engine (.epkg)",
    version
)]
pub struct Cli {
    /// Emit machine-readable JSON logs and results
    #[arg(long, global = true)]
    pub json: bool,

    /// Suppress interactive output and progress bars
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Enable verbose diagnostic logs
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Encrypt a file, stream, or directory into .epkg containers
    Encrypt(EncryptArgs),

    /// Decrypt a .epkg container, stream, or directory to plaintext
    Decrypt(DecryptArgs),

    /// Rotate the Key Encryption Key (KEK) of an .epkg container without payload re-encryption
    Rotate(RotateArgs),

    /// Inspect .epkg container metadata without decrypting the payload
    Inspect(InspectArgs),

    /// Verify cryptographic integrity, Header-MAC, and chunk AEAD tags without decrypting
    Verify(VerifyArgs),

    /// Generate a new public/private keypair for asymmetric multi-recipient encryption
    Keygen(KeygenArgs),

    /// Pack an executable or script into a standalone Self-Decrypting Executable (SFX)
    Pack(PackArgs),

    /// Pack a Python package folder or Node module directory into an in-memory loadable .epkg archive
    PackModule(PackModuleArgs),

    /// Shamir's Secret Sharing (M-of-N) break-glass emergency recovery commands
    #[command(subcommand)]
    Quorum(QuorumCommands),

    /// Display CPU hardware cryptographic acceleration status
    Info,
}

#[derive(Subcommand, Debug)]
pub enum QuorumCommands {
    /// Split a secret or generate a fresh quorum recovery keyset (M-of-N)
    Split(QuorumSplitArgs),
    /// Reconstruct a secret from M valid recovery shares
    Reconstruct(QuorumReconstructArgs),
}

#[derive(Args, Debug)]
pub struct QuorumSplitArgs {
    /// Minimum threshold of shares required to reconstruct (M)
    #[arg(short = 'm', long = "threshold", default_value_t = 3)]
    pub threshold: u8,

    /// Total number of shares to generate (N)
    #[arg(short = 'n', long = "shares", default_value_t = 5)]
    pub shares: u8,

    /// Optional directory to save individual share files into (e.g. ./shares/)
    #[arg(short = 'o', long = "out-dir", alias = "output-dir")]
    pub out_dir: Option<PathBuf>,

    /// Optional hex-encoded 32-byte secret to split (generates a random secret if omitted)
    #[arg(long)]
    pub secret: Option<String>,

    /// Environment variable containing a hex-encoded 32-byte secret to split
    #[arg(long)]
    pub secret_env: Option<String>,
}

#[derive(Args, Debug)]
pub struct QuorumReconstructArgs {
    /// Paths to recovery share files
    #[arg(short = 's', long = "shares", action = clap::ArgAction::Append)]
    pub share_files: Vec<PathBuf>,

    /// Raw armored share strings (can be repeated)
    #[arg(long = "share", action = clap::ArgAction::Append)]
    pub raw_shares: Vec<String>,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherArg {
    /// Automatically select optimal cipher (AES-NI hardware accelerated, ChaCha20 fallback)
    Auto,
    /// AES-256-GCM (FIPS-compliant, hardware accelerated)
    Aes256Gcm,
    /// ChaCha20-Poly1305 (software-optimized stream cipher)
    ChaCha20Poly1305,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CompressArg {
    /// No pre-encryption compression
    #[default]
    None,
    /// Zstandard streaming compression
    Zstd,
}

#[derive(Args, Debug)]
pub struct EncryptArgs {
    /// Input file or directory path (reads from standard input if omitted)
    pub input: Option<PathBuf>,

    /// Output .epkg file or directory path (positional; alternatively use -o / --output)
    #[arg(value_name = "OUTPUT")]
    pub output_pos: Option<PathBuf>,

    /// Output .epkg file or directory path (writes to standard output if omitted)
    #[arg(
        short = 'o',
        long = "output",
        value_name = "PATH",
        conflicts_with = "output_pos"
    )]
    pub output_flag: Option<PathBuf>,

    /// Passphrase for Argon2id key derivation (prompts securely if omitted)
    #[arg(short, long)]
    pub passphrase: Option<String>,

    /// Environment variable containing the passphrase
    #[arg(long)]
    pub passphrase_env: Option<String>,

    /// Path to a local keyfile containing a 256-bit key
    #[arg(short, long)]
    pub key_file: Option<PathBuf>,

    /// Public key recipient(s) (epkg-pub:... or epkg-pq-pub:..., can be repeated)
    #[arg(short = 'R', long = "recipient", action = clap::ArgAction::Append)]
    pub recipients: Vec<String>,

    /// Path(s) to file(s) containing recipient public keys (X25519 or Hybrid ML-KEM-768)
    #[arg(long = "recipient-file", action = clap::ArgAction::Append)]
    pub recipient_files: Vec<PathBuf>,

    /// Create an inline Shamir's Secret Sharing quorum recovery slot (e.g. 3:5 or 3/5)
    #[arg(long = "create-quorum")]
    pub create_quorum: Option<String>,

    /// Directory to output generated quorum share files when using --create-quorum
    #[arg(long = "quorum-out-dir")]
    pub quorum_out_dir: Option<PathBuf>,

    /// Cipher suite to use for chunk authenticated encryption
    #[arg(short, long, value_enum, default_value_t = CipherArg::Auto)]
    pub cipher: CipherArg,

    /// Pre-encryption compression algorithm (none, zstd)
    #[arg(short = 'z', long = "compress", value_enum, default_value_t = CompressArg::None)]
    pub compress: CompressArg,

    /// Pre-encryption compression level (e.g. 1-19, default: 3 for zstd)
    #[arg(long = "compress-level", default_value_t = 3)]
    pub compress_level: i32,

    /// Chunk size in bytes (default: 65536 = 64KB)
    #[arg(long, default_value_t = 65536)]
    pub chunk_size: u32,

    /// Recursively encrypt all files within the input directory
    #[arg(short, long)]
    pub recursive: bool,

    /// Argon2id memory cost in KiB (default: 65536 = 64MB)
    #[arg(long, default_value_t = 65536)]
    pub kdf_memory_kib: u32,

    /// Argon2id iteration count (default: 3)
    #[arg(long, default_value_t = 3)]
    pub kdf_iterations: u32,

    /// Argon2id parallelism factor (default: 4)
    #[arg(long, default_value_t = 4)]
    pub kdf_parallelism: u32,

    /// Number of worker threads for parallel chunk encryption (defaults to logical CPU cores)
    #[arg(short = 't', long)]
    pub threads: Option<usize>,

    /// Authenticated custom metadata tag in KEY=VALUE format (can be repeated)
    #[arg(long = "tag", action = clap::ArgAction::Append)]
    pub tags: Vec<String>,
}

impl EncryptArgs {
    /// Return the resolved output path from either `--output` / `-o` or the positional argument.
    #[must_use]
    pub fn resolved_output(&self) -> Option<&PathBuf> {
        self.output_flag.as_ref().or(self.output_pos.as_ref())
    }
}

#[derive(Args, Debug)]
pub struct DecryptArgs {
    /// Input .epkg file or directory path (reads from standard input if omitted)
    pub input: Option<PathBuf>,

    /// Output plaintext file or directory path (positional; alternatively use -o / --output)
    #[arg(value_name = "OUTPUT")]
    pub output_pos: Option<PathBuf>,

    /// Output plaintext file or directory path (writes to standard output if omitted)
    #[arg(
        short = 'o',
        long = "output",
        value_name = "PATH",
        conflicts_with = "output_pos"
    )]
    pub output_flag: Option<PathBuf>,

    /// Passphrase for Argon2id key derivation (prompts securely if omitted)
    #[arg(short, long)]
    pub passphrase: Option<String>,

    /// Environment variable containing the passphrase
    #[arg(long)]
    pub passphrase_env: Option<String>,

    /// Path to a local keyfile containing a 256-bit key
    #[arg(short, long)]
    pub key_file: Option<PathBuf>,

    /// Path to recipient private identity key file
    #[arg(short = 'i', long = "identity")]
    pub identity: Option<PathBuf>,

    /// Break-glass emergency recovery share files (can be repeated)
    #[arg(long = "shares", action = clap::ArgAction::Append)]
    pub shares: Vec<PathBuf>,

    /// Raw break-glass armored share strings (can be repeated)
    #[arg(long = "share", action = clap::ArgAction::Append)]
    pub raw_shares: Vec<String>,

    /// Recursively decrypt all .epkg files within the input directory
    #[arg(short, long)]
    pub recursive: bool,
}

impl DecryptArgs {
    /// Return the resolved output path from either `--output` / `-o` or the positional argument.
    #[must_use]
    pub fn resolved_output(&self) -> Option<&PathBuf> {
        self.output_flag.as_ref().or(self.output_pos.as_ref())
    }
}

#[derive(Args, Debug)]
pub struct KeygenArgs {
    /// Output path for generated private identity file (default: stdout)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Generate a Hybrid Post-Quantum keypair (X25519 + ML-KEM-768 / NIST FIPS 203)
    #[arg(long = "pq", alias = "hybrid-pqc")]
    pub pq: bool,

    /// Optional path to write the public key file for sharing with senders
    #[arg(long = "pub-out")]
    pub pub_output: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct RotateArgs {
    /// Target .epkg container file to rotate
    pub input: PathBuf,

    /// Output path for the rotated container (positional; overwrites input if omitted)
    #[arg(value_name = "OUTPUT")]
    pub output_pos: Option<PathBuf>,

    /// Output path for the rotated container (overwrites input if omitted)
    #[arg(
        short = 'o',
        long = "output",
        value_name = "PATH",
        conflicts_with = "output_pos"
    )]
    pub output_flag: Option<PathBuf>,

    /// Current passphrase of the container
    #[arg(long)]
    pub old_passphrase: Option<String>,

    /// Environment variable containing the current passphrase
    #[arg(long)]
    pub old_passphrase_env: Option<String>,

    /// New passphrase to encrypt the DEK under
    #[arg(long)]
    pub new_passphrase: Option<String>,

    /// Environment variable containing the new passphrase
    #[arg(long)]
    pub new_passphrase_env: Option<String>,

    /// Current keyfile path
    #[arg(long)]
    pub old_key_file: Option<PathBuf>,

    /// New keyfile path
    #[arg(long)]
    pub new_key_file: Option<PathBuf>,
}

impl RotateArgs {
    /// Return the resolved output path from either `--output` / `-o` or the positional argument.
    #[must_use]
    pub fn resolved_output(&self) -> Option<&PathBuf> {
        self.output_flag.as_ref().or(self.output_pos.as_ref())
    }
}

#[derive(Args, Debug)]
pub struct InspectArgs {
    /// Path to the target .epkg container file
    pub file: PathBuf,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Path to the target .epkg container file
    pub input: PathBuf,

    /// Passphrase for Argon2id key derivation (prompts securely if omitted)
    #[arg(short, long)]
    pub passphrase: Option<String>,

    /// Environment variable containing the passphrase
    #[arg(long)]
    pub passphrase_env: Option<String>,

    /// Path to a local keyfile containing a 256-bit key
    #[arg(short, long)]
    pub key_file: Option<PathBuf>,

    /// Path to recipient private identity key file
    #[arg(short = 'i', long = "identity")]
    pub identity: Option<PathBuf>,

    /// Break-glass emergency recovery share files (can be repeated)
    #[arg(long = "shares", action = clap::ArgAction::Append)]
    pub shares: Vec<PathBuf>,

    /// Raw break-glass armored share strings (can be repeated)
    #[arg(long = "share", action = clap::ArgAction::Append)]
    pub raw_shares: Vec<String>,

    /// Number of worker threads for parallel verification (defaults to logical CPU cores)
    #[arg(short = 't', long)]
    pub threads: Option<usize>,
}

#[derive(Args, Debug)]
pub struct PackArgs {
    /// Target executable or script file to protect
    pub input: PathBuf,

    /// Output standalone SFX executable path (positional; alternatively use -o / --output)
    #[arg(value_name = "OUTPUT")]
    pub output_pos: Option<PathBuf>,

    /// Output standalone SFX executable path (defaults to `<name>_protected.exe`)
    #[arg(
        short = 'o',
        long = "output",
        value_name = "PATH",
        conflicts_with = "output_pos"
    )]
    pub output_flag: Option<PathBuf>,

    /// Passphrase for Argon2id key derivation (prompts securely if omitted)
    #[arg(short, long)]
    pub passphrase: Option<String>,

    /// Environment variable containing the passphrase
    #[arg(long)]
    pub passphrase_env: Option<String>,

    /// Public key recipient(s) for asymmetric SFX unlock (X25519 `epkg-pub:...` or Hybrid `epkg-pq-pub:...`)
    #[arg(short = 'R', long = "recipient", action = clap::ArgAction::Append)]
    pub recipients: Vec<String>,

    /// Path(s) to file(s) containing recipient public keys (X25519 or Hybrid ML-KEM-768)
    #[arg(long = "recipient-file", action = clap::ArgAction::Append)]
    pub recipient_files: Vec<PathBuf>,

    /// Cipher suite to use for chunk authenticated encryption
    #[arg(short, long, value_enum, default_value_t = CipherArg::Auto)]
    pub cipher: CipherArg,

    /// Pre-encryption compression algorithm (none, zstd)
    #[arg(short = 'z', long = "compress", value_enum, default_value_t = CompressArg::None)]
    pub compress: CompressArg,

    /// Pre-encryption compression level (e.g. 1-19, default: 3 for zstd)
    #[arg(long = "compress-level", default_value_t = 3)]
    pub compress_level: i32,

    /// Custom path to the SFX launcher stub binary
    #[arg(long)]
    pub stub: Option<PathBuf>,

    /// Argon2id memory cost in KiB (default: 65536 = 64MB)
    #[arg(long, default_value_t = 65536)]
    pub kdf_memory_kib: u32,

    /// Argon2id iteration count (default: 3)
    #[arg(long, default_value_t = 3)]
    pub kdf_iterations: u32,

    /// Argon2id parallelism factor (default: 4)
    #[arg(long, default_value_t = 4)]
    pub kdf_parallelism: u32,

    /// Number of worker threads for parallel chunk encryption (defaults to logical CPU cores)
    #[arg(short = 't', long)]
    pub threads: Option<usize>,

    /// Authenticated custom metadata tag in KEY=VALUE format (can be repeated)
    #[arg(long = "tag", action = clap::ArgAction::Append)]
    pub tags: Vec<String>,

    /// Wrap the payload with the lightweight native OS GUI unlock stub (`ferroseal-sfx-gui`)
    #[arg(long = "gui", alias = "native-gui")]
    pub gui: bool,
}

impl PackArgs {
    /// Return the resolved output path from either `--output` / `-o` or the positional argument.
    #[must_use]
    pub fn resolved_output(&self) -> Option<&PathBuf> {
        self.output_flag.as_ref().or(self.output_pos.as_ref())
    }
}

#[derive(Args, Debug)]
pub struct PackModuleArgs {
    /// Target directory of the Python package or Node module to pack
    pub input: PathBuf,

    /// Output .epkg container file path (positional; alternatively use -o / --output)
    #[arg(value_name = "OUTPUT")]
    pub output_pos: Option<PathBuf>,

    /// Output .epkg container file path (defaults to `<package_name>.epkg`)
    #[arg(
        short = 'o',
        long = "output",
        value_name = "PATH",
        conflicts_with = "output_pos"
    )]
    pub output_flag: Option<PathBuf>,

    /// Override the root package/module name (defaults to input directory name)
    #[arg(long)]
    pub package_name: Option<String>,

    /// Passphrase for Argon2id key derivation (prompts securely if omitted)
    #[arg(short, long)]
    pub passphrase: Option<String>,

    /// Environment variable containing the passphrase
    #[arg(long)]
    pub passphrase_env: Option<String>,

    /// Path to a local keyfile containing a 256-bit key
    #[arg(short, long)]
    pub key_file: Option<PathBuf>,

    /// Public key recipient(s) for asymmetric envelope encryption (can be repeated)
    #[arg(short = 'R', long = "recipient", action = clap::ArgAction::Append)]
    pub recipients: Vec<String>,

    /// Path(s) to file(s) containing recipient public keys (X25519 or Hybrid ML-KEM-768)
    #[arg(long = "recipient-file", action = clap::ArgAction::Append)]
    pub recipient_files: Vec<PathBuf>,

    /// Create an inline Shamir's Secret Sharing quorum recovery slot (e.g. 3:5 or 3/5)
    #[arg(long = "create-quorum")]
    pub create_quorum: Option<String>,

    /// Directory to output generated quorum share files when using --create-quorum
    #[arg(long = "quorum-out-dir")]
    pub quorum_out_dir: Option<PathBuf>,

    /// Cipher suite to use for chunk authenticated encryption
    #[arg(short, long, value_enum, default_value_t = CipherArg::Auto)]
    pub cipher: CipherArg,

    /// Pre-encryption compression algorithm (none, zstd)
    #[arg(short = 'z', long = "compress", value_enum, default_value_t = CompressArg::Zstd)]
    pub compress: CompressArg,

    /// Pre-encryption compression level (e.g. 1-19, default: 3 for zstd)
    #[arg(long = "compress-level", default_value_t = 3)]
    pub compress_level: i32,

    /// Chunk size in bytes (default: 65536 = 64KB)
    #[arg(long, default_value_t = 65536)]
    pub chunk_size: u32,

    /// Argon2id memory cost in KiB (default: 65536 = 64MB)
    #[arg(long, default_value_t = 65536)]
    pub kdf_memory_kib: u32,

    /// Argon2id iteration count (default: 3)
    #[arg(long, default_value_t = 3)]
    pub kdf_iterations: u32,

    /// Argon2id parallelism factor (default: 4)
    #[arg(long, default_value_t = 4)]
    pub kdf_parallelism: u32,

    /// Number of worker threads for parallel chunk encryption (defaults to logical CPU cores)
    #[arg(short = 't', long)]
    pub threads: Option<usize>,
}

impl PackModuleArgs {
    /// Return the resolved output path from either `--output` / `-o` or the positional argument.
    #[must_use]
    pub fn resolved_output(&self) -> Option<&PathBuf> {
        self.output_flag.as_ref().or(self.output_pos.as_ref())
    }
}
