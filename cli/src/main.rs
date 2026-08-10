//! MKPE Command-Line Interface
//!
//! The canonical CLI tool for the Morse-Kirby Provenance Engine

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use colored::*;
use morse_kirby_core::{MkpeError, *};
use std::path::PathBuf;
use sha2::{Digest, Sha256};
use base64::Engine;

#[derive(Parser)]
#[command(name = "mkpe")]
#[command(author = "Morse-Kirby Provenance Engine")]
#[command(version = MKPE_VERSION)]
#[command(about = "Cryptographic provenance for creative and computational processes", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Verbose output
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Output format for automation-friendly commands
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
enum SignBackend {
    /// Ed25519 using `--key` / `mkpe_public.key` (local and test default).
    #[default]
    Local,
    /// Sigstore keyless via `cosign sign-blob` (ambient OIDC on GitHub Actions).
    CosignKeyless,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new cryptographic keypair
    Keygen {
        /// Output directory for keys (or JSON file for hardware keys)
        #[arg(short, long, default_value = ".")]
        output: PathBuf,

        /// Generate a TPM-backed key (private key sealed in TPM NV memory)
        #[arg(long, conflicts_with = "yubikey")]
        tpm: bool,

        /// Generate a YubiKey-backed key (derived from HMAC challenge-response)
        #[arg(long, conflicts_with = "tpm")]
        yubikey: bool,
    },

    /// Sign a file or directory
    Sign {
        /// Path to file or directory to sign
        path: PathBuf,

        /// Private key file
        #[arg(short, long)]
        key: PathBuf,

        /// Output .mkpe file path
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Verify a .mkpe bundle
    Verify {
        /// Path to .mkpe file
        path: PathBuf,

        /// Show detailed verification results
        #[arg(short, long)]
        detailed: bool,
    },

    /// Create a proof bundle from a directory
    Bundle {
        /// Directory to bundle
        path: PathBuf,

        /// Private key file
        #[arg(short, long)]
        key: PathBuf,

        /// Output .mkpe file
        #[arg(short, long)]
        output: PathBuf,

        /// Optional ownership chain JSON file to embed
        #[arg(long)]
        ownership: Option<PathBuf>,
    },

    /// Inspect a .mkpe file
    Inspect {
        /// Path to .mkpe file
        path: PathBuf,
        /// Export manifest to JSON
        /// Export manifest to JSON
        #[arg(short, long)]
        export_manifest: Option<PathBuf>,
    },

    /// Hash a file with SHA-256
    Hash {
        /// Path to file
        path: PathBuf,
    },

    /// Validate a C-DNA schema file
    ValidateCdna {
        /// Path to C-DNA JSON file
        path: PathBuf,

        /// Generate proof for the schema
        #[arg(short, long)]
        proof: bool,

        /// Private key file (required if --proof is used)
        #[arg(short, long)]
        key: Option<PathBuf>,
    },

    /// Show MKPE version and build information
    Version,

    /// DNA provenance commands for sidecar .mkpe proofs
    Dna {
        #[command(subcommand)]
        command: DnaCommands,
    },

    /// Build attestation commands for Layer 3 provenance
    Attest {
        #[command(subcommand)]
        command: AttestCommands,
    },

	/// DSSE envelope commands for industry-standard signing
	Dsse {
		#[command(subcommand)]
		command: DsseCommands,
	},

	/// Policy verification commands
	Policy {
		#[command(subcommand)]
		command: PolicyCommands,
	},

	/// Audit log integrity commands
	Audit {
		#[command(subcommand)]
		command: AuditCommands,
	},

	/// Multi-signature threshold commands
	Multisig {
		#[command(subcommand)]
		command: MultisigCommands,
	},

	/// Ownership transfer and provenance commands
	Ownership {
		#[command(subcommand)]
		command: OwnershipCommands,
	},

    /// Verify a SLSA build provenance attestation (DSSE-wrapped in-toto v1
    /// Statement). For ed25519 envelopes, validates the signature against
    /// `--pubkey`. For Sigstore keyless envelopes (with an embedded bundle),
    /// delegates to `cosign verify-blob` with `--certificate-identity` /
    /// `--certificate-oidc-issuer`.
    ///
    /// Exit codes (stable contract for CI consumers):
    ///   0  attestation valid (and artifact matches if --artifact supplied)
    ///   2  signature invalid or wrong key / cosign policy mismatch
    ///   3  schema validation failed
    ///   4  artifact digest mismatch
    ///   5  malformed envelope (parse / base64 / payload type)
    ///   6  legacy unsigned attestation (with --legacy)
    ///   1  any other error
    VerifyAttestation {
        /// Path to the DSSE envelope JSON file (typically `*.intoto.jsonl`
        /// or `*.attestation.json`). With --legacy, the path to a
        /// pre-Phase-1.5 `build_attestation.json` instead.
        path: PathBuf,

        /// Base64-encoded ed25519 public key, OR a path to a file containing
        /// one. Required when the envelope has no Sigstore bundle; ignored when
        /// a bundle is present (use `--certificate-identity` instead).
        #[arg(short = 'k', long)]
        pubkey: Option<String>,

        /// Expected Fulcio certificate identity (e.g. SLSA `builder.id`).
        /// Required when the attestation embeds a Sigstore bundle; ignored for
        /// pure ed25519 envelopes.
        #[arg(long)]
        certificate_identity: Option<String>,

        /// OIDC issuer URI for `cosign verify-blob --certificate-oidc-issuer`.
        #[arg(long, default_value = "https://token.actions.githubusercontent.com")]
        certificate_oidc_issuer: String,

        /// Optional artifact to cross-check. When supplied, the file's
        /// SHA-256 must match one of the subjects in the Statement.
        #[arg(short = 'a', long)]
        artifact: Option<PathBuf>,

        /// Emit machine-readable JSON instead of human-formatted output.
        /// Useful for CI consumers and `mkpe verify-release` composition.
        #[arg(long)]
        json: bool,

        /// Read the file as a pre-Phase-1.5 `build_attestation.json` rather
        /// than as a DSSE envelope. Legacy files are NOT cryptographically
        /// verifiable (the format had no real signature), so this mode is
        /// strictly informational and exits with code 6 to make it
        /// impossible to confuse with a real attestation.
        #[arg(long)]
        legacy: bool,
    },

    /// Verify a published SLSA Build L3 release artifact using upstream
    /// `slsa-verifier` (must be on PATH). Resolves provenance next to the
    /// artifact when not given, loads optional `trust_policy.json` for
    /// default `--source-uri`, and fails closed on non-zero verifier exit.
    ///
    /// Exit codes:
    ///   0  SLSA verification passed
    ///   2  verification failed (slsa-verifier non-zero)
    ///   5  missing artifact / provenance / trust policy / verifier
    ///   1  other error
    VerifyRelease {
        /// Path to the release binary (subject).
        artifact: PathBuf,

        /// Path to `.intoto.jsonl` provenance. Default: `<artifact>.intoto.jsonl`.
        #[arg(long)]
        provenance: Option<PathBuf>,

        /// Source repository URI as accepted by slsa-verifier
        /// (e.g. `github.com/VYRE-Studios/MKPE-core-version`).
        /// Defaults from `--trust-policy` when omitted.
        #[arg(long)]
        source_uri: Option<String>,

        /// Release tag that produced the artifact (e.g. `v1.3.0`).
        #[arg(long)]
        source_tag: String,

        /// Optional trust policy JSON (defaults: `./trust_policy.json` then
        /// next to the artifact).
        #[arg(long)]
        trust_policy: Option<PathBuf>,

        /// Path to `slsa-verifier` binary (default: search PATH).
        #[arg(long)]
        slsa_verifier: Option<PathBuf>,

        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },

    /// Produce a signed SLSA Build Provenance v1.0 attestation for an
    /// artifact. Reads the build context (source URI, ref, runner,
    /// toolchain, builder identity, timestamps) from a JSON file, hashes
    /// the artifact, parses Cargo.lock for the dependency closure,
    /// assembles an in-toto Statement, and signs it into a DSSE envelope.
    ///
    /// Intended for CI use: a release workflow assembles `--context`
    /// from `${{ github.* }}` variables, then invokes this command to
    /// emit the attestation alongside the artifact.
    BuildAttestation {
        /// Artifact to attest. Its SHA-256 becomes the subject digest.
        #[arg(short = 'a', long)]
        artifact: PathBuf,

        /// Path to Cargo.lock for the build. Each `[[package]]` with a
        /// registry checksum becomes a `resolvedDependency`.
        #[arg(short = 'l', long, default_value = "Cargo.lock")]
        lockfile: PathBuf,

        /// JSON file containing the build context. See
        /// `BuildContextSpec` in `morse_kirby_core::provenance::producer`
        /// for the schema.
        #[arg(short = 'c', long)]
        context: PathBuf,

        /// How to sign the envelope. `cosign-keyless` requires `cosign` on
        /// PATH and ambient OIDC (e.g. GitHub Actions with `id-token: write`).
        #[arg(long, value_enum, default_value_t = SignBackend::Local)]
        sign_backend: SignBackend,

        /// Private signing key file (base64-encoded 32-byte ed25519).
        /// Required when emitting `--output` with `--sign-backend local`;
        /// must be paired with `mkpe_public.key` alongside it.
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,

        /// Output path for the DSSE envelope. Omit when using `--statement-only`
        /// without signing.
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,

        /// Write the canonical in-toto Statement JSON (unsigned) to this path.
        /// May be combined with `--output` to also emit a signed envelope.
        /// When used **without** `--output`, no signing occurs (no `--key` /
        /// cosign required).
        #[arg(long)]
        statement_only: Option<PathBuf>,

        /// JSON map of `Cargo.lock` git `source` URL -> lowercase 64-hex
        /// SHA-256 of the checked-out source tree (CI-generated after
        /// `cargo fetch --locked`).
        #[arg(long)]
        git_dep_digests: Option<PathBuf>,

        /// Override the subject name in the attestation. Defaults to the
        /// artifact's file name. Useful when the build path differs from
        /// the released filename.
        #[arg(long)]
        artifact_name: Option<String>,
    },
}

#[derive(Subcommand)]
enum OwnershipCommands {
    /// Create a signed ownership transfer manifest
    Transfer {
        /// Asset ID being transferred
        #[arg(short, long)]
        asset: String,

        /// Previous manifest ID (or genesis ID for first transfer)
        #[arg(short, long)]
        previous: String,

        /// Seller's private key file
        #[arg(short = 'f', long)]
        from_key: PathBuf,

        /// Buyer's public key file
        #[arg(short = 't', long)]
        to_key: PathBuf,

        /// Optional marketplace escrow key file
        #[arg(short, long)]
        marketplace_key: Option<PathBuf>,

        /// Nonce for replay protection
        #[arg(short, long)]
        nonce: u64,

        /// Output JSON file for the transfer manifest
        #[arg(short, long)]
        output: PathBuf,

        /// Price string (e.g. "1.5")
        #[arg(long)]
        price: Option<String>,

        /// Currency or token
        #[arg(long)]
        currency: Option<String>,

        /// Royalty percentage on resales (0-100)
        #[arg(long)]
        royalty: Option<u8>,

        /// Maximum number of resales allowed
        #[arg(long)]
        max_resales: Option<u32>,
    },

    /// Add a signature to an existing transfer manifest
    Sign {
        /// Path to the transfer manifest JSON
        #[arg(short, long)]
        manifest: PathBuf,

        /// Private key file of the signer
        #[arg(short, long)]
        key: PathBuf,

        /// Output path for the updated manifest
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Verify an ownership chain from a directory of transfer manifests
    VerifyChain {
        /// Asset ID
        #[arg(short, long)]
        asset: String,

        /// Genesis manifest ID
        #[arg(short, long)]
        genesis: String,

        /// Directory containing transfer manifest JSON files
        #[arg(short, long)]
        chain_dir: PathBuf,

        /// Directory or comma-separated list of trusted public key files
        #[arg(short, long)]
        public_keys: String,
    },

    /// Revoke a transfer manifest
    Revoke {
        /// Transfer manifest ID to revoke
        #[arg(short, long)]
        transfer_id: String,

        /// Revocation authority private key
        #[arg(short, long)]
        key: PathBuf,

        /// Reason for revocation
        #[arg(short, long)]
        reason: String,

        /// Output JSON file for the revocation entry
        #[arg(short, long)]
        output: PathBuf,
    },
}


#[derive(Subcommand)]
enum DnaCommands {
    /// Create a sidecar .mkpe DNA proof for a file or folder
    Create {
        /// Artifact file or folder to prove
        artifact: PathBuf,

        /// Private key file
        #[arg(short, long)]
        key: PathBuf,

        /// Output .mkpe sidecar path
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Verify current artifact bytes against a .mkpe sidecar proof
    Verify {
        /// Artifact file or folder to verify
        artifact: PathBuf,

        /// .mkpe sidecar proof bundle
        #[arg(short, long)]
        bundle: PathBuf,

        /// Trusted public key expected to have signed the DNA proof
        #[arg(long)]
        public_key: Option<PathBuf>,
    },
    /// Embed a DNA provenance tag directly into a binary artifact
    Embed {
        /// Artifact file to tag
        artifact: PathBuf,

        /// Attestation JSON file whose hash will become the DNA payload
        #[arg(short, long)]
        attestation: PathBuf,

        /// Private key file (used to derive the DNA embedding secret)
        #[arg(short, long)]
        key: PathBuf,

        /// Output tagged artifact path (defaults to overwriting input)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// MIME type of the artifact (enables format-aware embedding).
        /// If omitted, the type is guessed from the file extension.
        #[arg(short = 'm', long)]
        mime_type: Option<String>,
    },
    /// Extract and verify a DNA tag from a binary artifact
    Extract {
        /// Tagged artifact file
        artifact: PathBuf,

        /// Private key file (used to derive the DNA embedding secret)
        #[arg(short, long)]
        key: PathBuf,

        /// Optional attestation JSON to compare against extracted DNA
        #[arg(short, long)]
        attestation: Option<PathBuf>,

        /// MIME type of the artifact (enables format-aware extraction).
        /// If omitted, the type is guessed from the file extension.
        #[arg(short = 'm', long)]
        mime_type: Option<String>,
    },
    /// Inspect a .mkpe DNA proof bundle
    Inspect {
        /// .mkpe sidecar proof bundle
        bundle: PathBuf,
    },
}

#[derive(Subcommand)]
enum AttestCommands {
    /// Generate a signed build attestation JSON document
    Generate {
        /// Artifact file or folder to attest
        subject: PathBuf,

        /// Private key file
        #[arg(short, long)]
        key: PathBuf,

        /// Output attestation JSON path
        #[arg(short, long)]
        output: PathBuf,

        /// Optional linked .mkpe sidecar bundle
        #[arg(long)]
        bundle: Option<PathBuf>,

        /// Operator or build system identity
        #[arg(long, default_value = "local")]
        attested_by: String,

        /// Build command to record in the attestation
        #[arg(long)]
        command: Option<String>,
    },

    /// Verify a signed build attestation JSON document
    Verify {
        /// Attestation JSON path
        attestation: PathBuf,

        /// Current subject file or folder to compare against the attestation
        #[arg(long)]
        subject: Option<PathBuf>,

        /// Trusted public key expected to have signed the attestation
        #[arg(long)]
        public_key: Option<PathBuf>,

        /// Optional linked .mkpe sidecar bundle
        #[arg(long)]
        bundle: Option<PathBuf>,
    },

    /// Inspect an attestation JSON document
    Inspect {
        /// Attestation JSON path
        attestation: PathBuf,
    },
}

#[derive(Subcommand)]
enum DsseCommands {
	/// Create a DSSE envelope from a manifest
	Create {
		/// Path to MKPE .mkpe file or manifest JSON
		manifest: PathBuf,
		/// Private key file
		#[arg(short, long)]
		key: PathBuf,
		/// Output DSSE envelope JSON path
		#[arg(short, long)]
		output: PathBuf,
	},
	/// Verify a DSSE envelope
	Verify {
		/// DSSE envelope JSON path
		envelope: PathBuf,
		/// Trusted public key file
		#[arg(short, long)]
		public_key: PathBuf,
	},
}

#[derive(Subcommand)]
enum PolicyCommands {
	/// Verify a manifest against a policy file
	Verify {
		/// Path to MKPE .mkpe file or manifest JSON
		manifest: PathBuf,
		/// Policy JSON file
		#[arg(short, long)]
		policy: PathBuf,
	},
}

#[derive(Subcommand)]
enum AuditCommands {
	/// Verify the chain integrity of an audit log
	VerifyChain {
		/// Path to audit log file
		log: PathBuf,
	},
	/// Compute the Merkle root of an audit log
	MerkleRoot {
		/// Path to audit log file
		log: PathBuf,
	},
}

#[derive(Subcommand)]
enum MultisigCommands {
	/// Create a multi-signature manifest from a single-signature manifest
	Create {
		/// Path to MKPE .mkpe file or manifest JSON
		manifest: PathBuf,
		/// Minimum signatures required
		#[arg(short, long)]
		threshold: usize,
		/// Output multi-signature manifest JSON path
		#[arg(short, long)]
		output: PathBuf,
	},
	/// Add a signature to a multi-signature manifest
	Add {
		/// Path to multi-signature manifest JSON
		manifest: PathBuf,
		/// Private key file
		#[arg(short, long)]
		key: PathBuf,
		/// Output path (defaults to overwriting input)
		#[arg(short, long)]
		output: Option<PathBuf>,
	},
	/// Verify a multi-signature manifest meets its threshold
	Verify {
		/// Path to multi-signature manifest JSON
		manifest: PathBuf,
		/// Trusted public key files (one or more)
		#[arg(short, long)]
		public_key: Vec<PathBuf>,
	},
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { output, tpm, yubikey } => keygen_command(output, cli.verbose, tpm, yubikey),
        Commands::Sign { path, key, output } => sign_command(path, key, output, cli.verbose),
        Commands::Verify { path, detailed } => verify_command(path, detailed, cli.verbose),
        Commands::Bundle { path, key, output, ownership } => {
            bundle_command(path, key, output, cli.verbose, ownership)
        }
        Commands::Inspect {
            path,
            export_manifest,
        } => inspect_command(path, export_manifest, cli.verbose),
        Commands::Hash { path } => hash_command(path, cli.verbose),
        Commands::ValidateCdna { path, proof, key } => {
            validate_cdna_command(path, proof, key, cli.verbose)
        }
        Commands::Version => version_command(),
        Commands::Dna { command } => dna_command(command, cli.verbose, cli.format),
        Commands::Attest { command } => attest_command(command, cli.format),
		Commands::Dsse { command } => dsse_command(command, cli.format),
		Commands::Policy { command } => policy_command(command, cli.format),
		Commands::Audit { command } => audit_command(command, cli.format),
		Commands::Multisig { command } => multisig_command(command, cli.format),
		Commands::Ownership { command } => ownership_command(command, cli.format),
        Commands::VerifyAttestation {
            path,
            pubkey,
            certificate_identity,
            certificate_oidc_issuer,
            artifact,
            json,
            legacy,
        } => verify_attestation_command(
            path,
            pubkey,
            certificate_identity,
            certificate_oidc_issuer,
            artifact,
            json,
            legacy,
            cli.verbose,
        ),
        Commands::VerifyRelease {
            artifact,
            provenance,
            source_uri,
            source_tag,
            trust_policy,
            slsa_verifier,
            json,
        } => verify_release_command(
            artifact,
            provenance,
            source_uri,
            source_tag,
            trust_policy,
            slsa_verifier,
            json,
            cli.verbose,
        ),
        Commands::BuildAttestation {
            artifact,
            lockfile,
            context,
            sign_backend,
            key,
            output,
            statement_only,
            git_dep_digests,
            artifact_name,
        } => build_attestation_command(
            artifact,
            lockfile,
            context,
            sign_backend,
            key,
            output,
            statement_only,
            git_dep_digests,
            artifact_name,
            cli.verbose,
        ),
    }
}

fn keygen_command(output: PathBuf, verbose: bool, tpm: bool, yubikey: bool) -> Result<()> {
    if tpm {
        println!("{}", "🔐 Generating TPM-backed key...".bold().cyan());
        let signing_key = morse_kirby_core::generate_tpm_key()
            .context("TPM key generation failed — ensure a TPM 2.0 device is available")?;

        let out_path = output.join("mkpe_tpm.key.json");
        let json = serde_json::to_string_pretty(&signing_key)
            .context("Failed to serialize TPM key")?;
        std::fs::write(&out_path, json)
            .context("Failed to write TPM key file")?;

        println!("{}", "✓ TPM-backed key generated successfully!".green().bold());
        println!("  {} {}", "Output:".bold(), out_path.display());
        println!("  {} {}", "Key ID:".bold(), signing_key.key_id());
        println!("  {} {}", "Public key:".bold(), &signing_key.public_key()?[..16]);
        println!("  {} {}", "Backend:".bold(), "TPM 2.0 NV memory".cyan());
        return Ok(());
    }

    if yubikey {
        println!("{}", "🔐 Generating YubiKey-backed key...".bold().cyan());
        let signing_key = morse_kirby_core::generate_yubikey_key()
            .context("YubiKey key generation failed — ensure a YubiKey is plugged in")?;

        let out_path = output.join("mkpe_yubikey.key.json");
        let json = serde_json::to_string_pretty(&signing_key)
            .context("Failed to serialize YubiKey key")?;
        std::fs::write(&out_path, json)
            .context("Failed to write YubiKey key file")?;

        println!("{}", "✓ YubiKey-backed key generated successfully!".green().bold());
        println!("  {} {}", "Output:".bold(), out_path.display());
        println!("  {} {}", "Key ID:".bold(), signing_key.key_id());
        println!("  {} {}", "Public key:".bold(), &signing_key.public_key()?[..16]);
        println!("  {} {}", "Backend:".bold(), "YubiKey HMAC-derived".cyan());
        return Ok(());
    }

    println!("{}", "🔐 Generating software Ed25519 keypair...".bold().cyan());
    let keypair = generate_keypair();

    std::fs::create_dir_all(&output).context("Failed to create key output directory")?;

    let private_key_path = output.join("mkpe_private.key");
    let public_key_path = output.join("mkpe_public.key");

    write_private_key(&private_key_path, &keypair.private_key)?;
    std::fs::write(&public_key_path, &keypair.public_key).context("Failed to write public key")?;

    println!("{}", "✓ Keypair generated successfully!".green().bold());
    println!("  {} {}", "Private key:".bold(), private_key_path.display());
    println!("  {} {}", "Public key:".bold(), public_key_path.display());
    println!("  {} {}", "Key ID:".bold(), keypair.key_id);

    if verbose {
        println!("\n{}", "WARNING:".yellow().bold());
        println!("Keep your private key secure. Anyone with access to it can sign on your behalf.");
    }

    Ok(())
}

#[cfg(unix)]
fn write_private_key(path: &PathBuf, private_key: &str) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .context("Failed to create private key with restricted permissions")?;
    file.write_all(private_key.as_bytes())
        .context("Failed to write private key")?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private_key(path: &PathBuf, private_key: &str) -> Result<()> {
    use std::io::Write as _;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .context("Failed to create private key without overwriting an existing key")?;
    file.write_all(private_key.as_bytes())
        .context("Failed to write private key")?;
    Ok(())
}

fn sign_command(
    path: PathBuf,
    key_path: PathBuf,
    output: Option<PathBuf>,
    _verbose: bool,
) -> Result<()> {
    println!("{} {}", "🔏 Signing:".bold().cyan(), path.display());
	
	let signing_key = load_signing_key(&key_path)?;
	
	let output_path = output.unwrap_or_else(|| morse_kirby_core::default_sidecar_path(&path));
	
	let archive = create_mkpe_bundle(&path, &signing_key, &output_path)
		.context("Failed to create MKPE bundle")?;


    let stats = archive.stats();

    println!("{}", "✓ Bundle created successfully!".green().bold());
    println!("  {} {}", "Output:".bold(), output_path.display());
    println!("  {} {}", "Bundles:".bold(), stats.bundle_count);
    println!("  {} {}", "Total proofs:".bold(), stats.total_proof_items);
    println!("  {} {}", "Root hash:".bold(), &stats.root_hash[..16]);
    println!("  {} {}", "Manifest ID:".bold(), stats.manifest_id);

    Ok(())
}

fn load_signing_key(key_path: &PathBuf) -> Result<morse_kirby_core::SigningKey> {
    let content = std::fs::read_to_string(key_path)
        .context("Failed to read key file")?;

    // Try new SigningKey JSON format first
    if let Ok(sk) = serde_json::from_str::<morse_kirby_core::SigningKey>(&content) {
        return Ok(sk);
    }

    // Fall back to legacy format: raw private key + separate public key file
    let private_key = content.trim().to_string();
    let public_key_path = key_path.with_file_name("mkpe_public.key");
    let public_key = std::fs::read_to_string(&public_key_path)
        .context("Failed to read public key (expected mkpe_public.key in same directory)")?;
    let key_id = uuid::Uuid::new_v4().to_string();
    let kp = morse_kirby_core::KeyPair::new(
        private_key,
        public_key.trim().to_string(),
        key_id,
    );
    Ok(morse_kirby_core::SigningKey::Software(kp))
}

/// Extract the software KeyPair from a SigningKey, erroring on hardware keys.
fn require_software_key(signing_key: &morse_kirby_core::SigningKey) -> Result<&morse_kirby_core::KeyPair> {
    match signing_key {
        morse_kirby_core::SigningKey::Software(kp) => Ok(kp),
        _ => Err(anyhow::anyhow!(
            "This command requires a software key. Hardware-backed keys do not expose private key material."
        )),
    }
}

fn verify_command(path: PathBuf, detailed: bool, verbose: bool) -> Result<()> {
    println!("{} {}", "🔍 Verifying:".bold().cyan(), path.display());

    let archive = MkpeArchive::load(&path).context("Failed to load MKPE archive")?;

    match archive.verify() {
        Ok(verified_archive) => {
            println!("{}", "✓ Verification PASSED".green().bold());

            if detailed || verbose {
                // Access inner archive from verified wrapper
                let archive = verified_archive.inner();
                let stats = archive.stats();
                println!("\n{}", "Bundle Information:".bold());
                println!("  {} {}", "Manifest ID:".bold(), stats.manifest_id);
                println!("  {} {}", "Root hash:".bold(), stats.root_hash);
                println!("  {} {}", "Bundle count:".bold(), stats.bundle_count);
                println!("  {} {}", "Total proofs:".bold(), stats.total_proof_items);
                println!(
                    "  {} {}",
                    "Created:".bold(),
                    stats.created_at.format("%Y-%m-%d %H:%M:%S UTC")
                );
                if stats.has_ownership {
                    println!("  {} {}", "Ownership:".bold(), "embedded".green());
                    println!("  {} {}", "Transfers:".bold(), stats.transfer_count);
                    if let Some(ref chain) = archive.ownership {
                        if let Some(owner) = chain.current_owner() {
                            println!("  {} {}", "Current owner:".bold(), owner);
                        }
                    }
                }

                println!("\n{}", "System Fingerprint:".bold());
                let fingerprint = &archive.manifest.system_fingerprint;
                println!("  {} {}", "User:".bold(), fingerprint.user);
                println!("  {} {}", "Platform:".bold(), fingerprint.platform);
                println!("  {} {}", "Hostname:".bold(), fingerprint.hostname);
                println!("  {} {}", "MKPE version:".bold(), fingerprint.mkpe_version);
            }
        }
        Err(e) => {
            println!("{}", "✗ Verification FAILED".red().bold());
            println!("  Error: {}", e);
            std::process::exit(1);
        }
    }

    Ok(())
}

fn bundle_command(
    path: PathBuf,
    key_path: PathBuf,
    output: PathBuf,
    _verbose: bool,
    ownership: Option<PathBuf>,
) -> Result<()> {
    println!("{} {}", "🗂️  Bundling:".bold().cyan(), path.display());

    let signing_key = load_signing_key(&key_path)?;

    let ownership_chain = if let Some(ref opath) = ownership {
        let json = std::fs::read_to_string(opath)
            .with_context(|| format!("Failed to read ownership chain: {}", opath.display()))?;
        let chain: morse_kirby_core::OwnershipChain = serde_json::from_str(&json)
            .with_context(|| "Invalid ownership chain JSON")?;
        Some(chain)
    } else {
        None
    };

    let archive = morse_kirby_core::create_mkpe_bundle_with_ownership(
        &path, &signing_key, &output, ownership_chain
    )
    .context("Failed to create MKPE bundle")?;

    let stats = archive.stats();

    println!("{}", "✓ Bundle created successfully!".green().bold());
    println!("  {} {}", "Output:".bold(), output.display());
    println!("  {} {}", "Bundles:".bold(), stats.bundle_count);
    println!("  {} {}", "Total proofs:".bold(), stats.total_proof_items);
    println!("  {} {}", "Root hash:".bold(), &stats.root_hash[..16]);
    println!("  {} {}", "Manifest ID:".bold(), stats.manifest_id);
    if stats.has_ownership {
        println!("  {} {}", "Ownership:".bold(), "embedded".green());
        println!("  {} {}", "Transfers:".bold(), stats.transfer_count);
    }

    Ok(())
}

fn inspect_command(path: PathBuf, export_manifest: Option<PathBuf>, _verbose: bool) -> Result<()> {
    println!("{} {}", "🔎 Inspecting:".bold().cyan(), path.display());

    let archive = MkpeArchive::load(&path).context("Failed to load MKPE archive")?;

    let stats = archive.stats();

    println!("\n{}", "Archive Statistics:".bold());
    println!("  {} {}", "Format version:".bold(), archive.format_version);
    println!(
        "  {} {}",
        "Schema version:".bold(),
        archive.manifest.schema_version
    );
    println!(
        "  {} {}",
        "Engine version:".bold(),
        archive.manifest.engine_version
    );
    println!("  {} {}", "Manifest ID:".bold(), stats.manifest_id);
    println!("  {} {}", "Bundle count:".bold(), stats.bundle_count);
    println!("  {} {}", "Total proofs:".bold(), stats.total_proof_items);
    println!(
        "  {} {}",
        "Created:".bold(),
        stats.created_at.format("%Y-%m-%d %H:%M:%S UTC")
    );
    println!("\n{}", "System Fingerprint:".bold());
    let fingerprint = &archive.manifest.system_fingerprint;
    println!("  {} {}", "User:".bold(), fingerprint.user);
    println!("  {} {}", "Platform:".bold(), fingerprint.platform);
    println!("  {} {}", "Hostname:".bold(), fingerprint.hostname);
    println!("  {} {}", "Process ID:".bold(), fingerprint.process_id);
    println!(
        "  {} {}",
        "Timestamp:".bold(),
        fingerprint.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
    );

    if stats.has_ownership {
        println!("\n{}", "Ownership Chain:".bold());
        println!("  {} {}", "Transfers:".bold(), stats.transfer_count);
        if let Some(ref chain) = archive.ownership {
            if let Some(owner) = chain.current_owner() {
                println!("  {} {}", "Current owner:".bold(), owner);
            }
            println!("  {} {}", "Asset ID:".bold(), &chain.asset_id);
            println!("  {} {}", "Genesis ID:".bold(), &chain.genesis_id);
        }
    }

    println!("\n{}", "Cryptographic Information:".bold());
    println!(
        "  {} {}",
        "Root hash:".bold(),
        archive.manifest.bundle_root_hash
    );
    println!(
        "  {} {}...",
        "Signature:".bold(),
        &archive.manifest.signature[..32]
    );
    println!(
        "  {} {}...",
        "Public key:".bold(),
        &archive.manifest.verifier_public_key[..32]
    );

    if let Some(export_path) = export_manifest {
        let manifest_json = serde_json::to_string_pretty(&archive.manifest)?;
        std::fs::write(&export_path, manifest_json)?;
        println!(
            "\n{} {}",
            "✓ Manifest exported to:".green(),
            export_path.display()
        );
    }

    Ok(())
}

fn hash_command(path: PathBuf, _verbose: bool) -> Result<()> {
    use sha2::{Digest, Sha256};

    let contents = std::fs::read(&path).context("Failed to read file")?;

    let mut hasher = Sha256::new();
    hasher.update(&contents);
    let hash = hex::encode(hasher.finalize());

    println!("{}", "SHA-256 Hash:".bold().cyan());
    println!("{}", hash);

    Ok(())
}

fn validate_cdna_command(
    path: PathBuf,
    generate_proof: bool,
    key_path: Option<PathBuf>,
    _verbose: bool,
) -> Result<()> {
    println!(
        "{} {}",
        "🧬 Validating C-DNA schema:".bold().cyan(),
        path.display()
    );

    let schema = CdnaSchema::from_file(&path).context("Failed to load C-DNA schema")?;

    println!("{}", "✓ Schema is valid JSON".green());
    println!("  {} {}", "C-DNA version:".bold(), schema.c_dna_version);
    println!("  {} {}", "Program ID:".bold(), schema.program_id);
    println!("  {} {}", "Intent:".bold(), schema.intent);
    println!("  {} {}", "Nodes:".bold(), schema.nodes.len());
    println!("  {} {}", "Edges:".bold(), schema.edges.len());

    let schema_hash = schema.calculate_hash();
    println!("  {} {}", "Schema hash:".bold(), schema_hash);

    if generate_proof {
        let key_path = key_path.context("--key is required when using --proof")?;

        let private_key =
            std::fs::read_to_string(&key_path).context("Failed to read private key")?;
        let public_key_path = key_path.with_file_name("mkpe_public.key");
        let public_key =
            std::fs::read_to_string(&public_key_path).context("Failed to read public key")?;

        let key_id = uuid::Uuid::new_v4().to_string();
        let signing_key = morse_kirby_core::SigningKey::Software(KeyPair::new(
            private_key.trim().to_string(),
            public_key.trim().to_string(),
            key_id,
        ));

        let proof = schema.create_proof(&signing_key)?;

        let proof_path = path.with_extension("cdna.proof.json");
        let proof_json = serde_json::to_string_pretty(&proof)?;
        std::fs::write(&proof_path, proof_json)?;

        println!(
            "\n{} {}",
            "✓ Proof generated:".green().bold(),
            proof_path.display()
        );
        println!("  {} {}", "Proof ID:".bold(), proof.proof_id);
    }

    Ok(())
}

fn dna_command(command: DnaCommands, verbose: bool, format: OutputFormat) -> Result<()> {
    match command {
        DnaCommands::Create {
            artifact,
            key,
            output,
        } => {
            let output_path =
                output.unwrap_or_else(|| morse_kirby_core::default_sidecar_path(&artifact));
            let signing_key = load_signing_key(&key)?;
            let archive = create_mkpe_bundle(&artifact, &signing_key, &output_path)
                .context("Failed to create MKPE DNA proof")?;
            let stats = archive.stats();

            if format == OutputFormat::Json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "created",
                        "artifact": artifact,
                        "sidecar": output_path,
                        "byte_proofs": stats.total_proof_items,
                        "root_hash": stats.root_hash,
                        "manifest_id": stats.manifest_id,
                    })
                );
            } else {
                println!("{}", "DNA proof created".green().bold());
                println!("  {} {}", "Artifact:".bold(), artifact.display());
                println!("  {} {}", "Sidecar:".bold(), output_path.display());
                println!("  {} {}", "Byte proofs:".bold(), stats.total_proof_items);
                println!("  {} {}", "Root hash:".bold(), stats.root_hash);
                println!("  {} {}", "Manifest ID:".bold(), stats.manifest_id);
            }
        }
        DnaCommands::Verify {
            artifact,
            bundle,
            public_key,
        } => {
            let archive = match MkpeArchive::load(&bundle) {
                Ok(archive) => archive,
                Err(error) => {
                    emit_dna_verify_failure(&artifact, &bundle, &error, format);
                    std::process::exit(3);
                }
            };
            let trusted_public_key = match public_key
                .as_ref()
                .map(std::fs::read_to_string)
                .transpose()
            {
                Ok(public_key) => public_key,
                Err(error) => {
                    emit_dna_verify_failure(&artifact, &bundle, &MkpeError::IoError(error), format);
                    std::process::exit(3);
                }
            };

            let verification = match trusted_public_key.as_deref() {
                Some(public_key) => archive.verify_artifact_with_public_key(&artifact, public_key),
                None => archive.verify_artifact(&artifact),
            };

            match verification {
                Ok(report) => {
                    let trusted = trusted_public_key.is_some();
                    if format == OutputFormat::Json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "status": "verified",
                                "trusted_signer": trusted,
                                "artifact": artifact,
                                "sidecar": bundle,
                                "verified_proofs": report.verified_proofs,
                                "root_hash": report.root_hash,
                                "manifest_id": report.manifest_id,
                            })
                        );
                    } else {
                        if trusted {
                            println!(
                                "{}",
                                "DNA verification PASSED (trusted signer)".green().bold()
                            );
                        } else {
                            println!(
                                "{}",
                                "DNA integrity PASSED (signer not trust-pinned)"
                                    .yellow()
                                    .bold()
                            );
                        }
                        println!("  {} {}", "Artifact:".bold(), artifact.display());
                        println!("  {} {}", "Sidecar:".bold(), bundle.display());
                        println!("  {} {}", "Verified proofs:".bold(), report.verified_proofs);
                        println!("  {} {}", "Root hash:".bold(), report.root_hash);
                    }
                }
                Err(error) => {
                    let code = if matches!(error, MkpeError::VerificationFailed(_)) {
                        2
                    } else {
                        3
                    };
                    emit_dna_verify_failure(&artifact, &bundle, &error, format);
                    std::process::exit(code);
                }
            }
        }
        DnaCommands::Inspect { bundle } => {
            inspect_command(bundle, None, verbose)?;
        }
        DnaCommands::Embed { artifact, attestation, key, output, mime_type } => {
            dna_embed_command(&artifact, &attestation, &key, output.as_ref(), format, mime_type.as_deref())?;
        }
        DnaCommands::Extract { artifact, key, attestation, mime_type } => {
            dna_extract_command(&artifact, &key, attestation.as_ref(), format, mime_type.as_deref())?;
        }
    }

    Ok(())
}
/// Embed a DNA provenance tag into a binary artifact.
///
/// When `mime_type` is `Some`, uses format-aware embedding (PNG, JSON, etc.).
/// When `None`, falls back to raw byte-level LSB.
fn dna_embed_command(
    artifact: &PathBuf,
    attestation_path: &PathBuf,
    key_path: &PathBuf,
    output: Option<&PathBuf>,
    format: OutputFormat,
    mime_type: Option<&str>,
) -> Result<()> {
    let attestation_bytes = std::fs::read(attestation_path)
        .with_context(|| format!("Failed to read attestation: {}", attestation_path.display()))?;
    let payload: [u8; 32] = {
        let mut hasher = Sha256::new();
        hasher.update(&attestation_bytes);
        hasher.finalize().into()
    };

    let signing_key = load_signing_key(key_path)?;
    let software_key = require_software_key(&signing_key)?;
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(&software_key.private_key)
        .map_err(|e| anyhow::anyhow!("Failed to decode private key: {}", e))?;
    if key_bytes.len() != 32 {
        return Err(anyhow::anyhow!("Private key must be 32 bytes for DNA secret derivation"));
    }
    let secret = morse_kirby_core::derive_dna_secret(
        key_bytes.as_slice().try_into().unwrap()
    );

    let file_bytes = std::fs::read(artifact)
        .with_context(|| format!("Failed to read artifact: {}", artifact.display()))?;

    let embedded = if let Some(mt) = mime_type {
        morse_kirby_core::embed_format_aware_with_payload(
            &file_bytes, mt, &secret, &payload
        ).with_context(|| "Format-aware DNA embedding failed")?
    } else {
        let mut buf = file_bytes;
        morse_kirby_core::embed_dna(
            &mut buf, &morse_kirby_core::DnaTag::from_payload(payload), &secret
        ).with_context(|| "DNA embedding failed")?;
        buf
    };

    let out_path = output.unwrap_or(artifact);
    std::fs::write(out_path, &embedded)
        .with_context(|| format!("Failed to write tagged artifact: {}", out_path.display()))?;

    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::json!({
                "status": "embedded",
                "artifact": artifact,
                "output": out_path,
                "attestation": attestation_path,
                "dna_payload": hex::encode(&payload),
                "mime_type": mime_type,
            })
        );
    } else {
        println!("{}", "DNA tag embedded".green().bold());
        println!("  {} {}", "Artifact:".bold(), artifact.display());
        println!("  {} {}", "Output:".bold(), out_path.display());
        println!("  {} {}", "Attestation:".bold(), attestation_path.display());
        println!("  {} {}", "DNA payload:".bold(), hex::encode(&payload));
        if let Some(mt) = mime_type {
            println!("  {} {}", "MIME type:".bold(), mt);
        }
    }
    Ok(())
}
/// Extract and optionally verify a DNA tag from a binary artifact.
///
/// When `mime_type` is `Some`, uses format-aware extraction (PNG, JSON, etc.).
/// When `None`, falls back to raw byte-level LSB.
fn dna_extract_command(
    artifact: &PathBuf,
    key_path: &PathBuf,
    attestation_path: Option<&PathBuf>,
    format: OutputFormat,
    mime_type: Option<&str>,
) -> Result<()> {
    let signing_key = load_signing_key(key_path)?;
    let software_key = require_software_key(&signing_key)?;
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(&software_key.private_key)
        .map_err(|e| anyhow::anyhow!("Failed to decode private key: {}", e))?;
    if key_bytes.len() != 32 {
        return Err(anyhow::anyhow!("Private key must be 32 bytes for DNA secret derivation"));
    }
    let secret = morse_kirby_core::derive_dna_secret(
        key_bytes.as_slice().try_into().unwrap()
    );

    let file_bytes = std::fs::read(artifact)
        .with_context(|| format!("Failed to read artifact: {}", artifact.display()))?;

    let tag = if let Some(mt) = mime_type {
        morse_kirby_core::extract_format_aware(&file_bytes, mt, &secret
        ).with_context(|| "Format-aware DNA extraction failed")?
    } else {
        morse_kirby_core::extract_dna(&file_bytes, &secret
        ).with_context(|| "DNA extraction failed — tag may be missing or corrupted")?
    };

    let mut verified = false;
    if let Some(path) = attestation_path {
        let attestation_bytes = std::fs::read(path)
            .with_context(|| format!("Failed to read attestation: {}", path.display()))?;
        let expected: [u8; 32] = {
            let mut hasher = Sha256::new();
            hasher.update(&attestation_bytes);
            hasher.finalize().into()
        };
        if tag.payload == expected {
            verified = true;
        } else {
            return Err(anyhow::anyhow!(
                "Extracted DNA payload does not match attestation hash\n  expected: {}\n  found:    {}",
                hex::encode(&expected),
                hex::encode(&tag.payload)
            ));
        }
    }

    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::json!({
                "status": if verified { "verified" } else { "extracted" },
                "artifact": artifact,
                "dna_payload": hex::encode(&tag.payload),
                "verified": verified,
                "mime_type": mime_type,
            })
        );
    } else {
        if verified {
            println!("{}", "DNA tag extracted and VERIFIED".green().bold());
        } else {
            println!("{}", "DNA tag extracted".green().bold());
        }
        println!("  {} {}", "Artifact:".bold(), artifact.display());
        println!("  {} {}", "DNA payload:".bold(), hex::encode(&tag.payload));
        if let Some(mt) = mime_type {
            println!("  {} {}", "MIME type:".bold(), mt);
        }
    }
    Ok(())
}
fn attest_command(command: AttestCommands, format: OutputFormat) -> Result<()> {
    match command {
        AttestCommands::Generate {
            subject,
            key,
            output,
            bundle,
            attested_by,
            command,
        } => {
            let signing_key = load_signing_key(&key)?;
            let attestation = create_build_attestation(
                &subject,
                &signing_key,
                AttestationOptions {
                    attested_by,
                    command,
                    bundle_path: bundle,
                },
            )
            .context("Failed to create build attestation")?;
            let attestation_json = serde_json::to_string_pretty(&attestation)?;
            std::fs::write(&output, attestation_json).context("Failed to write attestation")?;

            if format == OutputFormat::Json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "created",
                        "attestation": output,
                        "attestation_id": attestation.attestation_id,
                        "subject": subject,
                        "subject_sha256": attestation.subject_sha256,
                        "bundle_manifest_id": attestation.bundle_manifest_id,
                        "bundle_root_hash": attestation.bundle_root_hash,
                    })
                );
            } else {
                println!("{}", "Build attestation created".green().bold());
                println!("  {} {}", "Subject:".bold(), subject.display());
                println!("  {} {}", "Attestation:".bold(), output.display());
                println!(
                    "  {} {}",
                    "Attestation ID:".bold(),
                    attestation.attestation_id
                );
                println!(
                    "  {} {}",
                    "Subject SHA-256:".bold(),
                    attestation.subject_sha256
                );
                if let Some(root_hash) = attestation.bundle_root_hash {
                    println!("  {} {}", "Linked bundle root:".bold(), root_hash);
                }
            }
        }
        AttestCommands::Verify {
            attestation,
            subject,
            public_key,
            bundle,
        } => {
            let loaded = match load_attestation(&attestation) {
                Ok(attestation) => attestation,
                Err(error) => {
                    emit_attest_verify_failure(&attestation, &error, format);
                    std::process::exit(3);
                }
            };
            let Some(public_key) = public_key.as_ref() else {
                emit_attest_verify_failure(
                    &attestation,
                    &MkpeError::VerificationFailed(
                        "Trusted public key is required for attestation verification".to_string(),
                    ),
                    format,
                );
                std::process::exit(3);
            };
            let trusted_public_key = match std::fs::read_to_string(public_key) {
                Ok(public_key) => public_key,
                Err(error) => {
                    emit_attest_verify_failure(&attestation, &MkpeError::IoError(error), format);
                    std::process::exit(3);
                }
            };

            let verification = verify_build_attestation(
                &loaded,
                AttestationVerificationOptions {
                    subject_path: subject.clone(),
                    trusted_public_key: Some(trusted_public_key),
                    bundle_path: bundle,
                },
            );

            match verification {
                Ok(report) => {
                    if format == OutputFormat::Json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "status": "verified",
                                "attestation": attestation,
                                "attestation_id": report.attestation_id,
                                "subject_sha256": report.subject_sha256,
                                "trusted_signer": report.trusted_signer,
                                "signer_public_key": report.signer_public_key,
                                "bundle_manifest_id": report.bundle_manifest_id,
                                "bundle_root_hash": report.bundle_root_hash,
                            })
                        );
                    } else {
                        if report.trusted_signer {
                            println!(
                                "{}",
                                "Attestation verification PASSED (trusted signer)"
                                    .green()
                                    .bold()
                            );
                        } else {
                            println!(
                                "{}",
                                "Attestation integrity PASSED (signer not trust-pinned)"
                                    .yellow()
                                    .bold()
                            );
                        }
                        println!("  {} {}", "Attestation:".bold(), attestation.display());
                        if let Some(subject) = subject {
                            println!("  {} {}", "Subject:".bold(), subject.display());
                        }
                        println!("  {} {}", "Subject SHA-256:".bold(), report.subject_sha256);
                    }
                }
                Err(error) => {
                    let code = if matches!(error, MkpeError::VerificationFailed(_)) {
                        2
                    } else {
                        3
                    };
                    emit_attest_verify_failure(&attestation, &error, format);
                    std::process::exit(code);
                }
            }
        }
        AttestCommands::Inspect { attestation } => {
            let loaded = load_attestation(&attestation)?;
            if format == OutputFormat::Json {
                println!("{}", serde_json::to_string(&loaded)?);
            } else {
                println!(
                    "{} {}",
                    "Inspecting attestation:".bold().cyan(),
                    attestation.display()
                );
                println!("  {} {}", "Attestation ID:".bold(), loaded.attestation_id);
                println!("  {} {}", "Subject:".bold(), loaded.subject_path);
                println!("  {} {:?}", "Subject kind:".bold(), loaded.subject_kind);
                println!("  {} {}", "Subject SHA-256:".bold(), loaded.subject_sha256);
                println!("  {} {}", "Attested by:".bold(), loaded.attested_by);
                println!(
                    "  {} {}",
                    "Signer public key:".bold(),
                    loaded.signer_public_key
                );
                if let Some(root_hash) = loaded.bundle_root_hash {
                    println!("  {} {}", "Linked bundle root:".bold(), root_hash);
                }
            }
        }
    }

    Ok(())
}

fn load_attestation(path: &PathBuf) -> morse_kirby_core::Result<BuildAttestation> {
    let content = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&content)?)
}

fn emit_attest_verify_failure(attestation: &PathBuf, error: &MkpeError, format: OutputFormat) {
    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::json!({
                "status": "failed",
                "attestation": attestation,
                "reason": error.to_string(),
            })
        );
        return;
    }

    println!("{}", "Attestation verification FAILED".red().bold());
    println!("  {} {}", "Attestation:".bold(), attestation.display());
    println!("  {} {}", "Reason:".bold(), error);
}

fn emit_dna_verify_failure(
    artifact: &PathBuf,
    bundle: &PathBuf,
    error: &MkpeError,
    format: OutputFormat,
) {
    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::json!({
                "status": "failed",
                "artifact": artifact,
                "sidecar": bundle,
                "reason": error.to_string(),
            })
        );
        return;
    }

    println!("{}", "DNA verification FAILED".red().bold());
    println!("  {} {}", "Artifact:".bold(), artifact.display());
    println!("  {} {}", "Sidecar:".bold(), bundle.display());
    println!("  {} {}", "Reason:".bold(), error);
}

fn version_command() -> Result<()> {
    println!("{}", "Morse-Kirby Provenance Engine (MKPE)".bold().cyan());
    println!("Version: {}", MKPE_VERSION.bold());
    println!("Schema Version: {}", SCHEMA_VERSION);
    println!("\n{}", "Lineage:".bold());
    println!("  ADNA → Structural mapping");
    println!("  CDNA → Component identity");
    println!("  MKPE → Cryptographic provenance");
    println!("\n{}", "Core Principle:".italic());
    println!("  \"Every verified object carries its own truth.\"");

    Ok(())
}

fn load_manifest(path: &PathBuf) -> Result<Manifest> {
	let content = std::fs::read_to_string(path).context("Failed to read manifest file")?;
	serde_json::from_str(&content).context("Failed to parse manifest JSON")
}

fn dsse_command(command: DsseCommands, format: OutputFormat) -> Result<()> {
	match command {
		DsseCommands::Create { manifest: manifest_path, key, output } => {
			let signing_key = load_signing_key(&key)?;
			let manifest = load_manifest(&manifest_path)?;
			let envelope = DSSEEnvelope::from_manifest(&manifest, &signing_key)
				.map_err(|e| anyhow::anyhow!("Failed to create DSSE envelope: {}", e))?;
			let json = envelope.to_json()
				.map_err(|e| anyhow::anyhow!("Failed to serialize DSSE envelope: {}", e))?;
			std::fs::write(&output, json).context("Failed to write DSSE envelope")?;
			if format == OutputFormat::Json {
				println!("{}", serde_json::json!({"status": "created", "envelope": output }));
			} else {
				println!("{}", "DSSE envelope created".green().bold());
				println!("  {} {}", "Envelope:".bold(), output.display());
			}
		}
		DsseCommands::Verify { envelope: envelope_path, public_key } => {
			let public_key = std::fs::read_to_string(&public_key).context("Failed to read public key")?;
			let envelope_str = std::fs::read_to_string(&envelope_path).context("Failed to read DSSE envelope")?;
			let envelope = DSSEEnvelope::from_json(&envelope_str)
				.map_err(|e| anyhow::anyhow!("Failed to parse DSSE envelope: {}", e))?;
			if envelope.verify(public_key.trim())
				.map_err(|e| anyhow::anyhow!("Verification error: {}", e))? {
				if format == OutputFormat::Json {
					println!("{}", serde_json::json!({"status": "verified", "envelope": envelope_path, "trusted_signer": true }));
				} else {
					println!("{}", "DSSE envelope verification PASSED".green().bold());
					println!("  {} {}", "Envelope:".bold(), envelope_path.display());
				}
			} else {
				if format == OutputFormat::Json {
					println!("{}", serde_json::json!({"status": "failed", "envelope": envelope_path, "reason": "signature invalid" }));
				} else {
					println!("{}", "DSSE envelope verification FAILED".red().bold());
				}
				std::process::exit(2);
			}
		}
	}
	Ok(())
}

fn policy_command(command: PolicyCommands, format: OutputFormat) -> Result<()> {
	match command {
		PolicyCommands::Verify { manifest: manifest_path, policy } => {
			let manifest = load_manifest(&manifest_path)?;
			let engine = PolicyEngine::load_from_json(&policy)
				.map_err(|e| anyhow::anyhow!("Failed to load policy: {}", e))?;
			match engine.verify(&manifest) {
				Ok(true) => {
					if format == OutputFormat::Json {
						println!("{}", serde_json::json!({"status": "verified", "manifest": manifest_path, "policy": policy }));
					} else {
						println!("{}", "Policy verification PASSED".green().bold());
					}
				}
				Ok(false) => {
					if format == OutputFormat::Json {
						println!("{}", serde_json::json!({"status": "failed", "manifest": manifest_path, "policy": policy, "reason": "policy conditions not met" }));
					} else {
						println!("{}", "Policy verification FAILED".red().bold());
					}
					std::process::exit(2);
				}
				Err(e) => {
					if format == OutputFormat::Json {
						println!("{}", serde_json::json!({"status": "error", "reason": e.to_string() }));
					} else {
						println!("{}", format!("Policy verification error: {}", e).red().bold());
					}
					std::process::exit(3);
				}
			}
		}
	}
	Ok(())
}

fn audit_command(command: AuditCommands, _format: OutputFormat) -> Result<()> {
	match command {
		AuditCommands::VerifyChain { log } => {
			let audit_log = AuditLog::new(&log)?;
			match audit_log.verify_chain() {
				Ok(true) => println!("{}", "Audit chain integrity PASSED".green().bold()),
				Ok(false) => {
					println!("{}", "Audit chain integrity FAILED".red().bold());
					std::process::exit(2);
				}
				Err(e) => {
					println!("{}", format!("Audit chain error: {}", e).red().bold());
					std::process::exit(3);
				}
			}
		}
		AuditCommands::MerkleRoot { log } => {
			let audit_log = AuditLog::new(&log)?;
			match audit_log.compute_merkle_root() {
				Ok(Some(root)) => {
					println!("{}", "Audit log Merkle root:".bold().cyan());
					println!("{}", root);
				}
				Ok(None) => println!("{}", "Audit log is empty (no Merkle root)".yellow().bold()),
				Err(e) => {
					println!("{}", format!("Merkle root error: {}", e).red().bold());
					std::process::exit(3);
				}
			}
		}
	}
	Ok(())
}

fn multisig_command(command: MultisigCommands, format: OutputFormat) -> Result<()> {
	match command {
		MultisigCommands::Create { manifest: manifest_path, threshold, output } => {
			let manifest = load_manifest(&manifest_path)?;
			let msm = MultiSignatureManifest::new(manifest, threshold);
			let json = serde_json::to_string_pretty(&msm)?;
			std::fs::write(&output, json).context("Failed to write multi-signature manifest")?;
			if format == OutputFormat::Json {
				println!("{}", serde_json::json!({"status": "created", "output": output, "threshold": threshold }));
			} else {
				println!("{}", "Multi-signature manifest created".green().bold());
				println!("  {} {}", "Output:".bold(), output.display());
				println!("  {} {}", "Threshold:".bold(), threshold);
			}
		}
		MultisigCommands::Add { manifest: manifest_path, key, output } => {
			let signing_key = load_signing_key(&key)?;
			let content = std::fs::read_to_string(&manifest_path).context("Failed to read manifest")?;
			let mut msm: MultiSignatureManifest = serde_json::from_str(&content).context("Failed to parse multi-signature manifest")?;
			msm.add_signature(&signing_key)
				.map_err(|e| anyhow::anyhow!("Failed to add signature: {}", e))?;
			let out_path = output.unwrap_or(manifest_path);
			let json = serde_json::to_string_pretty(&msm)?;
			std::fs::write(&out_path, json).context("Failed to write multi-signature manifest")?;
			if format == OutputFormat::Json {
				println!("{}", serde_json::json!({"status": "signature_added", "signatures": msm.multisig.signatures.len(), "output": out_path }));
			} else {
				println!("{}", "Signature added to multi-signature manifest".green().bold());
				println!("  {} {}", "Signatures:".bold(), msm.multisig.signatures.len());
			}
		}
		MultisigCommands::Verify { manifest: manifest_path, public_key } => {
			let content = std::fs::read_to_string(&manifest_path).context("Failed to read manifest")?;
			let msm: MultiSignatureManifest = serde_json::from_str(&content).context("Failed to parse multi-signature manifest")?;
			let mut trusted = Vec::new();
			for pk_path in &public_key {
				let pk = std::fs::read_to_string(pk_path).context("Failed to read public key")?;
				trusted.push(pk.trim().to_string());
			}
			match msm.verify(&trusted) {
				Ok(true) => {
					if format == OutputFormat::Json {
						println!("{}", serde_json::json!({"status": "verified", "manifest": manifest_path, "threshold_met": true }));
					} else {
						println!("{}", "Multi-signature verification PASSED".green().bold());
						println!("  {} {}", "Signatures:".bold(), msm.multisig.signatures.len());
						println!("  {} {}", "Threshold:".bold(), msm.multisig.threshold);
					}
				}
				Ok(false) => {
					if format == OutputFormat::Json {
						println!("{}", serde_json::json!({"status": "failed", "manifest": manifest_path, "reason": "threshold not met" }));
					} else {
						println!("{}", "Multi-signature verification FAILED (threshold not met)".red().bold());
					}
					std::process::exit(2);
				}
				Err(e) => {
					if format == OutputFormat::Json {
						println!("{}", serde_json::json!({"status": "error", "reason": e.to_string() }));
					} else {
						println!("{}", format!("Multi-signature verification error: {}", e).red().bold());
					}
					std::process::exit(3);
				}
			}
		}
	}
	Ok(())
}

fn ownership_command(command: OwnershipCommands, format: OutputFormat) -> Result<()> {
    match command {
        OwnershipCommands::Transfer {
            asset,
            previous,
            from_key,
            to_key,
            marketplace_key,
            nonce,
            output,
            price,
            currency,
            royalty,
            max_resales,
        } => {
            ownership_transfer_command(
                asset, previous, from_key, to_key, marketplace_key, nonce,
                output, price, currency, royalty, max_resales, format,
            )?
        }
        OwnershipCommands::Sign { manifest, key, output } => {
            ownership_sign_command(&manifest, &key, &output, format)?
        }
        OwnershipCommands::VerifyChain {
            asset,
            genesis,
            chain_dir,
            public_keys,
        } => {
            ownership_verify_chain_command(&asset, &genesis, &chain_dir, &public_keys, format)?
        }
        OwnershipCommands::Revoke {
            transfer_id,
            key,
            reason,
            output,
        } => {
            ownership_revoke_command(&transfer_id, &key, &reason, &output, format)?
        }
    }
    Ok(())
}

fn ownership_transfer_command(
    asset: String,
    previous: String,
    from_key: PathBuf,
    to_key: PathBuf,
    marketplace_key: Option<PathBuf>,
    nonce: u64,
    output: PathBuf,
    price: Option<String>,
    currency: Option<String>,
    royalty: Option<u8>,
    max_resales: Option<u32>,
    format: OutputFormat,
) -> Result<()> {
    let seller = load_signing_key(&from_key)?;
    let seller_key_id = public_key_to_key_id(&seller.public_key()?);
    let seller = seller.with_key_id(seller_key_id);
    let buyer_pubkey = std::fs::read_to_string(&to_key)
        .with_context(|| format!("Failed to read buyer public key: {}", to_key.display()))?;
    let buyer_pubkey = buyer_pubkey.trim().to_string();
    let buyer_key_id = public_key_to_key_id(&buyer_pubkey);

    let marketplace_key_id = marketplace_key.as_ref().map(|path| {
        let pk = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read marketplace public key: {}", path.display()))
            .unwrap();
        public_key_to_key_id(pk.trim())
    });

    let terms = morse_kirby_core::TransferTerms {
        price,
        currency,
        royalty_percentage: royalty,
        max_resale_count: max_resales,
        custom: std::collections::HashMap::new(),
    };

    let mut required_signers = vec![seller.key_id(), buyer_key_id.clone()];
    if let Some(ref mkid) = marketplace_key_id {
        required_signers.push(mkid.clone());
    }

    let mut manifest = morse_kirby_core::TransferManifest::new(
        asset.clone(),
        Some(previous.clone()),
        seller.key_id(),
        buyer_key_id,
        marketplace_key_id,
        nonce,
        terms,
        required_signers,
    );

    // Seller signs first
    manifest.sign(&seller)
        .with_context(|| "Seller failed to sign transfer manifest")?;

    // Marketplace signs if provided
    if let Some(ref path) = marketplace_key {
        let market_keypair = load_signing_key(path)
            .with_context(|| "Failed to load marketplace key for signing")?;
        let market_key_id = public_key_to_key_id(&market_keypair.public_key()?);
        let market_keypair = market_keypair.with_key_id(market_key_id);
        manifest.sign(&market_keypair)
            .with_context(|| "Marketplace failed to sign transfer manifest")?;
    }

    let json = serde_json::to_string_pretty(&manifest)
        .with_context(|| "Failed to serialize transfer manifest")?;
    std::fs::write(&output, json)
        .with_context(|| format!("Failed to write transfer manifest: {}", output.display()))?;

    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::json!({
                "status": "created",
                "transfer_id": manifest.transfer_id,
                "asset": asset,
                "previous": previous,
                "from": seller.key_id(),
                "to": manifest.to_key_id,
                "output": output,
                "executed": manifest.is_valid(),
            })
        );
    } else {
        println!("{}", "Ownership transfer manifest created".green().bold());
        println!("  {} {}", "Transfer ID:".bold(), manifest.transfer_id);
        println!("  {} {}", "Asset:".bold(), asset);
        println!("  {} {}", "From:".bold(), seller.key_id());
        println!("  {} {}", "To:".bold(), manifest.to_key_id);
        println!("  {} {}", "Output:".bold(), output.display());
        if manifest.is_valid() {
            println!("  {}", "Status: Executed (all signatures present)".green().bold());
        } else {
            println!("  {}", "Status: Proposed (awaiting buyer signature)".yellow().bold());
        }
    }
    Ok(())
}

fn ownership_sign_command(
    manifest_path: &PathBuf,
    key_path: &PathBuf,
    output: &PathBuf,
    format: OutputFormat,
) -> Result<()> {
    let json = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("Failed to read manifest: {}", manifest_path.display()))?;
    let mut manifest: morse_kirby_core::TransferManifest = serde_json::from_str(&json)
        .with_context(|| "Failed to parse transfer manifest JSON")?;

    let signing_key = load_signing_key(key_path)?;
    let key_id = public_key_to_key_id(&signing_key.public_key()?);
    let signing_key = signing_key.with_key_id(key_id);
    manifest
        .sign(&signing_key)
        .with_context(|| format!("Failed to sign manifest with key {}", signing_key.key_id()))?;

    let updated = serde_json::to_string_pretty(&manifest)
        .with_context(|| "Failed to serialize updated manifest")?;
    std::fs::write(output, updated)
        .with_context(|| format!("Failed to write updated manifest: {}", output.display()))?;

    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::json!({
                "status": "signed",
                "transfer_id": manifest.transfer_id,
                "signer": signing_key.key_id(),
                "executed": manifest.is_valid(),
                "output": output,
            })
        );
    } else {
        println!("{}", "Transfer manifest signed".green().bold());
        println!("  {} {}", "Transfer ID:".bold(), manifest.transfer_id);
        println!("  {} {}", "Signer:".bold(), signing_key.key_id());
        if manifest.is_valid() {
            println!("  {}", "Status: Executed (all required signatures present)".green().bold());
        } else {
            println!("  {}", "Status: Proposed (awaiting more signatures)".yellow().bold());
        }
    }
    Ok(())
}

fn ownership_verify_chain_command(
    asset: &str,
    genesis: &str,
    chain_dir: &PathBuf,
    public_keys: &str,
    format: OutputFormat,
) -> Result<()> {
    let mut chain = morse_kirby_core::OwnershipChain::new(asset.to_string(), genesis.to_string());

    // Load trusted public keys
    let pk_map = load_public_keys(public_keys)?;

    // Read all manifest JSON files in chain_dir
    let entries = std::fs::read_dir(chain_dir)
        .with_context(|| format!("Failed to read chain directory: {}", chain_dir.display()))?;

    let mut manifests: Vec<morse_kirby_core::TransferManifest> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            let json = std::fs::read_to_string(&path)
                .with_context(|| format!("Failed to read manifest: {}", path.display()))?;
            let manifest: morse_kirby_core::TransferManifest = serde_json::from_str(&json)
                .with_context(|| format!("Failed to parse manifest: {}", path.display()))?;
            manifests.push(manifest);
        }
    }

    // Sort manifests into chain order by following previous_manifest_id links
    // from genesis onward
    let mut ordered = Vec::new();
    let mut expected_prev = Some(genesis.to_string());
    while let Some(ref target) = expected_prev {
        let pos = manifests.iter().position(|m| {
            m.previous_manifest_id.as_ref() == Some(target)
        });
        if let Some(idx) = pos {
            let m = manifests.remove(idx);
            expected_prev = Some(m.transfer_id.clone());
            ordered.push(m);
        } else {
            break;
        }
    }

    // Append each in order
    for manifest in ordered {
        if let Err(e) = chain.append(manifest, &pk_map) {
            if format == OutputFormat::Json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "invalid",
                        "asset": asset,
                        "genesis": genesis,
                        "reason": e.to_string(),
                    })
                );
            } else {
                println!("{}", "Ownership chain verification FAILED".red().bold());
                println!("  {} {}", "Reason:".bold(), e);
            }
            std::process::exit(2);
        }
    }

    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::json!({
                "status": if chain.is_valid() { "valid" } else { "invalid" },
                "asset": asset,
                "genesis": genesis,
                "transfer_count": chain.transfer_count(),
                "current_owner": chain.current_owner(),
                "valid": chain.is_valid(),
            })
        );
    } else {
        println!("{}", "Ownership chain verified".green().bold());
        println!("  {} {}", "Asset:".bold(), asset);
        println!("  {} {}", "Genesis:".bold(), genesis);
        println!("  {} {}", "Transfers:".bold(), chain.transfer_count());
        if let Some(owner) = chain.current_owner() {
            println!("  {} {}", "Current owner:".bold(), owner);
        } else {
            println!("  {}", "Current owner: (genesis only)".bold());
        }
        if chain.is_valid() {
            println!("  {}", "Chain status: VALID".green().bold());
        } else {
            println!("  {}", "Chain status: INVALID".red().bold());
        }
    }
    Ok(())
}

fn ownership_revoke_command(
    transfer_id: &str,
    key_path: &PathBuf,
    reason: &str,
    output: &PathBuf,
    format: OutputFormat,
) -> Result<()> {
    let signing_key = load_signing_key(key_path)?;
    let key_id = public_key_to_key_id(&signing_key.public_key()?);
    let signing_key = signing_key.with_key_id(key_id);
    let revocation = morse_kirby_core::RevocationEntry::new(
        transfer_id.to_string(),
        reason.to_string(),
        &signing_key,
    )
	.with_context(|| "Failed to create revocation entry")?;

    let json = serde_json::to_string_pretty(&revocation)
        .with_context(|| "Failed to serialize revocation entry")?;
    std::fs::write(output, json)
        .with_context(|| format!("Failed to write revocation: {}", output.display()))?;

    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::json!({
                "status": "revoked",
                "transfer_id": transfer_id,
                "revoked_by": signing_key.key_id(),
                "reason": reason,
                "output": output,
            })
        );
    } else {
        println!("{}", "Revocation entry created".green().bold());
        println!("  {} {}", "Transfer ID:".bold(), transfer_id);
        println!("  {} {}", "Revoked by:".bold(), signing_key.key_id());
        println!("  {} {}", "Reason:".bold(), reason);
        println!("  {} {}", "Output:".bold(), output.display());
    }
    Ok(())
}

/// Derive a deterministic key ID from a base64-encoded public key.
fn public_key_to_key_id(pubkey: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(pubkey.trim().as_bytes());
    hex::encode(&hasher.finalize()[..8])
}

/// Load a map of key_id -> public_key from a comma-separated list of
/// file paths, or from all `.pub` / `.key` files in a directory.
fn load_public_keys(spec: &str) -> Result<std::collections::HashMap<String, String>> {
    let mut map = std::collections::HashMap::new();
    let path = std::path::Path::new(spec);

    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let p = entry.path();
            let ext = p.extension().and_then(|s| s.to_str());
            if ext == Some("pub") || ext == Some("key") {
                let content = std::fs::read_to_string(&p)?;
                let pk = content.trim().to_string();
                let key_id = public_key_to_key_id(&pk);
                map.insert(key_id, pk);
            }
        }
    } else {
        // Treat as comma-separated file paths
        for piece in spec.split(',') {
            let piece = piece.trim();
            if piece.is_empty() {
                continue;
            }
            let content = std::fs::read_to_string(piece)?;
            let pk = content.trim().to_string();
            let key_id = public_key_to_key_id(&pk);
            map.insert(key_id, pk);
        }
    }

    Ok(map)
}

// ---------------------------------------------------------------------------
// SLSA Build Provenance v1.0 -- DSSE-wrapped in-toto v1 Statements
// ---------------------------------------------------------------------------

/// Stable exit codes for `verify-attestation`. CI consumers branch on these,
/// so adding new codes is fine; renumbering existing ones is a breaking change.
mod verify_exit {
    pub const SIG_INVALID: i32 = 2;
    pub const SCHEMA_INVALID: i32 = 3;
    pub const ARTIFACT_MISMATCH: i32 = 4;
    pub const MALFORMED_ENVELOPE: i32 = 5;
    pub const LEGACY_UNSIGNED: i32 = 6;
}

fn verify_attestation_command(
    path: PathBuf,
    pubkey_arg: Option<String>,
    certificate_identity: Option<String>,
    certificate_oidc_issuer: String,
    artifact: Option<PathBuf>,
    json_output: bool,
    legacy: bool,
    verbose: bool,
) -> Result<()> {
    use morse_kirby_core::{DsseEnvelope, MkpeError};

    if legacy {
        return verify_legacy_attestation(path, json_output);
    }

    let envelope_bytes = std::fs::read(&path)
        .with_context(|| format!("Failed to read attestation file: {}", path.display()))?;

    let envelope: DsseEnvelope = match serde_json::from_slice(&envelope_bytes) {
        Ok(env) => env,
        Err(e) => {
            slsa_emit_failure(json_output, "malformed_envelope", &e.to_string(), &path);
            std::process::exit(verify_exit::MALFORMED_ENVELOPE);
        }
    };

    let has_bundle = envelope
        .signatures
        .first()
        .and_then(|s| s.sigstore_bundle.as_ref())
        .is_some();

    if certificate_identity.is_some() && !has_bundle {
        anyhow::bail!(
            "--certificate-identity was set but this attestation has no Sigstore bundle; \
             use --pubkey for ed25519-signed envelopes."
        );
    }

    let statement = if has_bundle {
        let identity = certificate_identity.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "This attestation embeds a Sigstore bundle. Pass --certificate-identity \
                 (typically the SLSA builder.id, e.g. workflow URI@ref) and optionally \
                 --certificate-oidc-issuer (default: GitHub Actions)."
            )
        })?;
        let issuer = certificate_oidc_issuer.trim();
        match envelope.verify_cosign_keyless(identity, issuer) {
            Ok(s) => s,
            Err(MkpeError::VerificationFailed(msg)) => {
                slsa_emit_failure(json_output, "signature_invalid", &msg, &path);
                std::process::exit(verify_exit::SIG_INVALID);
            }
            Err(MkpeError::SchemaValidation(msg)) => {
                slsa_emit_failure(json_output, "schema_invalid", &msg, &path);
                std::process::exit(verify_exit::SCHEMA_INVALID);
            }
            Err(MkpeError::DsseError(msg)) => {
                slsa_emit_failure(json_output, "malformed_envelope", &msg, &path);
                std::process::exit(verify_exit::MALFORMED_ENVELOPE);
            }
            Err(MkpeError::JsonError(e)) => {
                slsa_emit_failure(json_output, "malformed_envelope", &e.to_string(), &path);
                std::process::exit(verify_exit::MALFORMED_ENVELOPE);
            }
            Err(other) => return Err(other.into()),
        }
    } else {
        let pubkey_b64 = match pubkey_arg {
            Some(arg) => slsa_resolve_pubkey(&arg).context("Failed to resolve --pubkey argument")?,
            None => {
                anyhow::bail!(
                    "--pubkey is required for ed25519 envelopes. \
                     For Sigstore keyless attestations (with an embedded bundle), \
                     pass --certificate-identity (and optionally --certificate-oidc-issuer). \
                     To inspect a legacy `build_attestation.json` without verification, add --legacy."
                );
            }
        };

        match envelope.verify(&pubkey_b64) {
            Ok(s) => s,
            Err(MkpeError::VerificationFailed(msg)) => {
                slsa_emit_failure(json_output, "signature_invalid", &msg, &path);
                std::process::exit(verify_exit::SIG_INVALID);
            }
            Err(MkpeError::SchemaValidation(msg)) => {
                slsa_emit_failure(json_output, "schema_invalid", &msg, &path);
                std::process::exit(verify_exit::SCHEMA_INVALID);
            }
            Err(MkpeError::DsseError(msg)) => {
                slsa_emit_failure(json_output, "malformed_envelope", &msg, &path);
                std::process::exit(verify_exit::MALFORMED_ENVELOPE);
            }
            Err(MkpeError::JsonError(e)) => {
                slsa_emit_failure(json_output, "malformed_envelope", &e.to_string(), &path);
                std::process::exit(verify_exit::MALFORMED_ENVELOPE);
            }
            Err(other) => return Err(other.into()),
        }
    };

    if let Some(artifact_path) = artifact.as_ref() {
        let actual = slsa_hash_file_sha256(artifact_path).with_context(|| {
            format!("Failed to hash artifact: {}", artifact_path.display())
        })?;
        let matched = statement
            .subject
            .iter()
            .any(|s| s.digest.sha256.eq_ignore_ascii_case(&actual));
        if !matched {
            let names: Vec<&str> = statement.subject.iter().map(|s| s.name.as_str()).collect();
            slsa_emit_failure(
                json_output,
                "artifact_mismatch",
                &format!(
                    "artifact sha256={actual} does not match any subject digest (subjects: {names:?})"
                ),
                &path,
            );
            std::process::exit(verify_exit::ARTIFACT_MISMATCH);
        }
    }

    slsa_emit_success(json_output, &path, &statement, artifact.as_deref(), verbose);
    Ok(())
}

mod verify_release_exit {
    pub const VERIFY_FAILED: i32 = 2;
    pub const MISSING: i32 = 5;
}

#[derive(Debug, serde::Deserialize)]
struct TrustPolicyFile {
    version: u32,
    source_uri: String,
    #[serde(default)]
    allowed_builders: Vec<String>,
    #[serde(default)]
    allowed_tag_pattern: Option<String>,
}

fn verify_release_command(
    artifact: PathBuf,
    provenance: Option<PathBuf>,
    source_uri: Option<String>,
    source_tag: String,
    trust_policy: Option<PathBuf>,
    slsa_verifier: Option<PathBuf>,
    json_output: bool,
    verbose: bool,
) -> Result<()> {
    if !artifact.is_file() {
        emit_release_fail(
            json_output,
            "missing_artifact",
            &format!("artifact not found: {}", artifact.display()),
        );
        std::process::exit(verify_release_exit::MISSING);
    }

    let prov_path = provenance.unwrap_or_else(|| {
        let mut p = artifact.clone();
        let name = artifact
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("artifact");
        p.set_file_name(format!("{name}.intoto.jsonl"));
        p
    });
    if !prov_path.is_file() {
        emit_release_fail(
            json_output,
            "missing_provenance",
            &format!("provenance not found: {}", prov_path.display()),
        );
        std::process::exit(verify_release_exit::MISSING);
    }

    let policy = load_trust_policy(trust_policy.as_deref(), artifact.parent())?;
    let uri = match source_uri.or_else(|| policy.as_ref().map(|p| p.source_uri.clone())) {
        Some(u) if !u.trim().is_empty() => u,
        _ => {
            emit_release_fail(
                json_output,
                "missing_source_uri",
                "pass --source-uri or provide trust_policy.json with source_uri",
            );
            std::process::exit(verify_release_exit::MISSING);
        }
    };

    if let Some(pol) = policy.as_ref() {
        if let Some(pat) = pol.allowed_tag_pattern.as_deref() {
            let re = regex_lite_tag(pat);
            if !re(&source_tag) {
                emit_release_fail(
                    json_output,
                    "tag_policy",
                    &format!("source-tag {source_tag:?} rejected by allowed_tag_pattern {pat:?}"),
                );
                std::process::exit(verify_release_exit::VERIFY_FAILED);
            }
        }
    }

    let verifier_bin = resolve_slsa_verifier(slsa_verifier.as_deref())?;
    if verbose {
        eprintln!(
            "slsa-verifier={} artifact={} provenance={} source-uri={} source-tag={}",
            verifier_bin.display(),
            artifact.display(),
            prov_path.display(),
            uri,
            source_tag
        );
    }

    let output = std::process::Command::new(&verifier_bin)
        .arg("verify-artifact")
        .arg("--provenance-path")
        .arg(&prov_path)
        .arg("--source-uri")
        .arg(&uri)
        .arg("--source-tag")
        .arg(&source_tag)
        .arg(&artifact)
        .output()
        .with_context(|| {
            format!(
                "failed to execute slsa-verifier at {}",
                verifier_bin.display()
            )
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let combined = format!("{stdout}{stderr}");

    if !output.status.success() {
        emit_release_fail(
            json_output,
            "slsa_verifier_failed",
            &format!(
                "slsa-verifier exited {:?}\n{combined}",
                output.status.code()
            ),
        );
        std::process::exit(verify_release_exit::VERIFY_FAILED);
    }

    if let Some(pol) = policy.as_ref() {
        if !pol.allowed_builders.is_empty() {
            let ok = pol
                .allowed_builders
                .iter()
                .any(|b| combined.contains(b.as_str()) || combined.contains(&builder_path_only(b)));
            if !ok {
                emit_release_fail(
                    json_output,
                    "builder_policy",
                    &format!(
                        "verifier output did not mention any allowed_builders in trust_policy: {:?}",
                        pol.allowed_builders
                    ),
                );
                std::process::exit(verify_release_exit::VERIFY_FAILED);
            }
        }
    }

    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "code": "verified",
                "artifact": artifact.display().to_string(),
                "provenance": prov_path.display().to_string(),
                "source_uri": uri,
                "source_tag": source_tag,
                "slsa_verifier": verifier_bin.display().to_string(),
                "stdout": stdout,
                "stderr": stderr,
            })
        );
    } else {
        print!("{combined}");
        println!(
            "{} release verified: {} @ {}",
            "✓".green().bold(),
            artifact.display(),
            source_tag
        );
    }
    Ok(())
}

fn builder_path_only(builder: &str) -> String {
    // Accept either full URI@ref or path portion in verifier text.
    builder
        .split('@')
        .next()
        .unwrap_or(builder)
        .trim()
        .to_string()
}

fn regex_lite_tag(pattern: &str) -> impl Fn(&str) -> bool + '_ {
    // Minimal glob-ish: if pattern looks like a regex (^...$), use basic checks;
    // otherwise require exact match. Avoid pulling the `regex` crate just for this.
    move |tag: &str| {
        if pattern.starts_with('^') && pattern.ends_with('$') {
            // Supported shape from trust_policy: ^v[0-9]+\.[0-9]+\.[0-9]+.*$
            if pattern == r"^v[0-9]+\.[0-9]+\.[0-9]+.*$" || pattern == "^v[0-9]+\\.[0-9]+\\.[0-9]+.*$" {
                let rest = tag.strip_prefix('v').unwrap_or("");
                let mut parts = rest.splitn(2, |c: char| c == '-' || c == '+');
                let semver = parts.next().unwrap_or("");
                let nums: Vec<&str> = semver.split('.').collect();
                return nums.len() >= 3 && nums.iter().take(3).all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            }
            // Fallback: substring after stripping anchors is not full regex — exact on inner.
            let inner = &pattern[1..pattern.len() - 1];
            tag == inner
        } else {
            tag == pattern
        }
    }
}

fn load_trust_policy(
    explicit: Option<&std::path::Path>,
    artifact_dir: Option<&std::path::Path>,
) -> Result<Option<TrustPolicyFile>> {
    let candidates: Vec<PathBuf> = match explicit {
        Some(p) => vec![p.to_path_buf()],
        None => {
            let mut v = vec![PathBuf::from("trust_policy.json")];
            if let Some(dir) = artifact_dir {
                v.push(dir.join("trust_policy.json"));
            }
            v
        }
    };
    for c in candidates {
        if c.is_file() {
            let text = std::fs::read_to_string(&c)
                .with_context(|| format!("read trust policy {}", c.display()))?;
            let pol: TrustPolicyFile = serde_json::from_str(&text)
                .with_context(|| format!("parse trust policy {}", c.display()))?;
            if pol.version != 1 {
                anyhow::bail!("unsupported trust_policy version {} in {}", pol.version, c.display());
            }
            return Ok(Some(pol));
        }
    }
    if explicit.is_some() {
        anyhow::bail!("trust policy file not found");
    }
    Ok(None)
}

fn resolve_slsa_verifier(explicit: Option<&std::path::Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        anyhow::bail!("slsa-verifier not found at {}", p.display());
    }
    // Search PATH
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in ["slsa-verifier", "slsa-verifier.exe"] {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    eprintln!(
        "{}",
        "slsa-verifier not found on PATH. Install from \
         https://github.com/slsa-framework/slsa-verifier/releases \
         or pass --slsa-verifier <path>."
            .red()
    );
    std::process::exit(verify_release_exit::MISSING);
}

fn emit_release_fail(json_output: bool, code: &str, msg: &str) {
    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "ok": false,
                "code": code,
                "error": msg,
            })
        );
    } else {
        eprintln!("{} {}: {}", "✗".red().bold(), code, msg);
    }
}

/// Inspect a pre-Phase-1.5 `build_attestation.json`. These files contained
/// a placeholder signature string and were never actually signed -- they
/// were documentation artifacts describing a freeze event. We parse them
/// for the user's benefit (so they can see what the freeze claimed), but
/// we ALWAYS exit with code 6 to make it impossible to mistake this for a
/// real cryptographic verification.
fn verify_legacy_attestation(path: PathBuf, json_output: bool) -> Result<()> {
    let bytes = std::fs::read(&path)
        .with_context(|| format!("Failed to read legacy attestation: {}", path.display()))?;

    let parsed: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            slsa_emit_failure(json_output, "malformed_envelope", &e.to_string(), &path);
            std::process::exit(verify_exit::MALFORMED_ENVELOPE);
        }
    };

    let engine_version = parsed.get("engine_version").and_then(|v| v.as_str()).unwrap_or("<unknown>");
    let manifest_id = parsed
        .get("engine_manifest_id")
        .and_then(|v| v.as_str())
        .unwrap_or("<unknown>");
    let root_hash = parsed.get("root_hash").and_then(|v| v.as_str()).unwrap_or("<unknown>");
    let timestamp = parsed.get("timestamp_utc").and_then(|v| v.as_str()).unwrap_or("<unknown>");
    let attested_by = parsed.get("attested_by").and_then(|v| v.as_str()).unwrap_or("<unknown>");
    let signature = parsed.get("signature").and_then(|v| v.as_str()).unwrap_or("");
    let placeholder = signature.starts_with("To be generated") || signature.is_empty();

    if json_output {
        let report = serde_json::json!({
            "ok": false,
            "code": "legacy_unsigned",
            "message": "legacy build_attestation.json: documentation artifact, not a verifiable attestation",
            "attestation_path": path.display().to_string(),
            "claims": {
                "engine_version": engine_version,
                "manifest_id": manifest_id,
                "root_hash": root_hash,
                "timestamp_utc": timestamp,
                "attested_by": attested_by,
                "signature_present": !placeholder,
            },
        });
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else {
        eprintln!("{}", "⚠ Legacy attestation: UNVERIFIABLE".yellow().bold());
        eprintln!();
        eprintln!(
            "This file uses the pre-Phase-1.5 attestation format. The format had no\n\
             actual cryptographic signature; it was a self-documenting JSON file\n\
             describing a freeze event. It is preserved for historical context only."
        );
        eprintln!();
        eprintln!("{}", "File claims (informational, NOT cryptographically verified):".bold());
        eprintln!("  {} {}", "Engine version:".bold(), engine_version);
        eprintln!("  {} {}", "Manifest ID:   ".bold(), manifest_id);
        eprintln!("  {} {}", "Root hash:     ".bold(), root_hash);
        eprintln!("  {} {}", "Timestamp:     ".bold(), timestamp);
        eprintln!("  {} {}", "Attested by:   ".bold(), attested_by);
        if placeholder {
            eprintln!(
                "  {} {}",
                "Signature:     ".bold(),
                "<placeholder -- file was never signed>".red()
            );
        } else {
            eprintln!("  {} {}", "Signature:     ".bold(), "<present, but format is non-standard>".yellow());
        }
        eprintln!();
        eprintln!(
            "To produce a real, signed attestation for the current build, use:\n  \
             mkpe build-attestation --artifact <path> --context <ctx.json> \\\n    \
                                    --sign-backend local --key <key> --output <envelope.intoto.jsonl>\n\
             or on GitHub Actions with cosign installed:\n  \
             mkpe build-attestation ... --sign-backend cosign-keyless --output <envelope.intoto.jsonl>"
        );
    }

    std::process::exit(verify_exit::LEGACY_UNSIGNED);
}

fn build_attestation_command(
    artifact: PathBuf,
    lockfile: PathBuf,
    context: PathBuf,
    sign_backend: SignBackend,
    key_path: Option<PathBuf>,
    output: Option<PathBuf>,
    statement_only: Option<PathBuf>,
    git_dep_digests: Option<PathBuf>,
    artifact_name: Option<String>,
    verbose: bool,
) -> Result<()> {
    use morse_kirby_core::{
        prepare_attestation, produce_attestation_with_options, BuildContext, BuildContextSpec,
        CosignCliKeylessSigner, KeyPair, ProduceOptions,
    };
    use std::collections::BTreeMap;

    if output.is_none() && statement_only.is_none() {
        anyhow::bail!(
            "specify --output (signed DSSE envelope), --statement-only (unsigned canonical Statement), or both"
        );
    }

    println!("{} {}", "📝 Building attestation for:".bold().cyan(), artifact.display());

    let spec: BuildContextSpec = {
        let text = std::fs::read_to_string(&context)
            .with_context(|| format!("Failed to read context file: {}", context.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("Failed to parse context JSON at {}", context.display()))?
    };

    let ctx = BuildContext::from_spec(spec, artifact.clone(), lockfile, artifact_name)
        .context("Failed to assemble BuildContext from spec")?;

    let git_map: Option<BTreeMap<String, String>> = match &git_dep_digests {
        Some(p) => {
            let text = std::fs::read_to_string(p)
                .with_context(|| format!("Failed to read --git-dep-digests file: {}", p.display()))?;
            Some(serde_json::from_str(&text).with_context(|| {
                format!(
                    "Failed to parse --git-dep-digests JSON at {}",
                    p.display()
                )
            })?)
        }
        None => None,
    };

    let opts = ProduceOptions {
        git_dep_digests: git_map.as_ref(),
    };

    if let Some(out_path) = &output {
        if matches!(sign_backend, SignBackend::Local) {
            let kp = key_path.as_ref().context(
                "--key is required when using --sign-backend local with --output (signed envelope)",
            )?;
            let private_key = std::fs::read_to_string(kp)
                .with_context(|| format!("Failed to read private key: {}", kp.display()))?;
            let public_key_path = kp.with_file_name("mkpe_public.key");
            let public_key = std::fs::read_to_string(&public_key_path).with_context(|| {
                format!(
                    "Failed to read public key (expected {} alongside the private key)",
                    public_key_path.display()
                )
            })?;
            let key = KeyPair::new(
                private_key.trim().to_string(),
                public_key.trim().to_string(),
                uuid::Uuid::new_v4().to_string(),
            );
            let result = produce_attestation_with_options(&ctx, &key, opts).context("Failed to produce attestation")?;
            emit_build_warnings(&result.warnings);
            write_envelope_and_maybe_statement(result, out_path, statement_only.as_ref(), verbose)?;
        } else {
            let signer = CosignCliKeylessSigner::new(ctx.builder_id.clone());
            let result =
                produce_attestation_with_options(&ctx, &signer, opts).context("Failed to produce attestation")?;
            emit_build_warnings(&result.warnings);
            write_envelope_and_maybe_statement(result, out_path, statement_only.as_ref(), verbose)?;
        }
    } else if let Some(stmt_path) = &statement_only {
        let (statement, warnings) =
            prepare_attestation(&ctx, opts).context("Failed to build attestation statement")?;
        statement
            .validate_schema()
            .context("Statement failed schema validation")?;
        emit_build_warnings(&warnings);
        write_statement_bytes(&statement, stmt_path)?;
        if verbose {
            println!("  {} {}", "Statement:".bold(), stmt_path.display());
        }
        println!("{}", "✓ Canonical statement written".green().bold());
    }

    Ok(())
}

fn emit_build_warnings(warnings: &[String]) {
    for w in warnings {
        eprintln!("{} {}", "⚠".yellow().bold(), w.yellow());
    }
}

fn write_statement_bytes(
    statement: &morse_kirby_core::Statement,
    path: &std::path::Path,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create output directory: {}", parent.display())
            })?;
        }
    }
    let bytes = statement
        .to_canonical_json()
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    std::fs::write(path, bytes).with_context(|| format!("Failed to write {}", path.display()))?;
    Ok(())
}

fn write_envelope_and_maybe_statement(
    result: morse_kirby_core::ProducedAttestation,
    out_path: &std::path::Path,
    statement_only: Option<&std::path::PathBuf>,
    verbose: bool,
) -> Result<()> {
    if let Some(stmt_path) = statement_only {
        write_statement_bytes(&result.statement, stmt_path)?;
        if verbose {
            println!("  {} {}", "Statement:".bold(), stmt_path.display());
        }
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create output directory: {}", parent.display())
            })?;
        }
    }
    let json = serde_json::to_string_pretty(&result.envelope)
        .context("Failed to serialize DSSE envelope")?;
    std::fs::write(out_path, json)
        .with_context(|| format!("Failed to write attestation: {}", out_path.display()))?;

    println!("{}", "✓ Attestation produced".green().bold());
    println!("  {} {}", "Output:".bold(), out_path.display());
    println!(
        "  {} {} subject(s)",
        "Subjects:".bold(),
        result.statement.subject.len()
    );
    println!(
        "  {} {}",
        "Builder:".bold(),
        result.statement.predicate.run_details.builder.id
    );
    println!(
        "  {} {} dependency digest(s)",
        "Resolved:".bold(),
        result
            .statement
            .predicate
            .build_definition
            .resolved_dependencies
            .len()
    );
    if !result.warnings.is_empty() {
        println!(
            "  {} {} (see stderr)",
            "Warnings:".bold(),
            result.warnings.len()
        );
    }
    if verbose {
        for s in &result.statement.subject {
            println!("    - {} sha256={}", s.name, s.digest.sha256);
        }
    }
    Ok(())
}

fn slsa_resolve_pubkey(arg: &str) -> Result<String> {
    let trimmed = arg.trim();
    let as_path = PathBuf::from(trimmed);
    if as_path.is_file() {
        Ok(std::fs::read_to_string(&as_path)
            .with_context(|| format!("Failed to read pubkey file: {}", as_path.display()))?
            .trim()
            .to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn slsa_hash_file_sha256(p: &std::path::Path) -> Result<String> {
    let bytes = std::fs::read(p)?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(hex::encode(h.finalize()))
}

fn slsa_emit_failure(json_output: bool, code: &str, message: &str, path: &std::path::Path) {
    if json_output {
        let payload = serde_json::json!({
            "ok": false,
            "code": code,
            "message": message,
            "attestation_path": path.display().to_string(),
        });
        println!("{}", serde_json::to_string(&payload).unwrap_or_default());
    } else {
        eprintln!("{}", "✗ Verification FAILED".red().bold());
        eprintln!("  {} {}", "Reason:".bold(), code);
        eprintln!("  {} {}", "Detail:".bold(), message);
    }
}

fn slsa_emit_success(
    json_output: bool,
    path: &std::path::Path,
    statement: &morse_kirby_core::Statement,
    artifact: Option<&std::path::Path>,
    verbose: bool,
) {
    if json_output {
        let payload = serde_json::json!({
            "ok": true,
            "attestation_path": path.display().to_string(),
            "artifact_path": artifact.map(|p| p.display().to_string()),
            "builder_id": statement.predicate.run_details.builder.id,
            "build_type": statement.predicate.build_definition.build_type,
            "subjects": statement.subject.iter().map(|s| serde_json::json!({
                "name": s.name,
                "sha256": s.digest.sha256,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string(&payload).unwrap_or_default());
        return;
    }

    println!("{}", "✓ Attestation VALID".green().bold());
    println!("  {} {}", "Builder:".bold(), statement.predicate.run_details.builder.id);
    println!("  {} {}", "Build type:".bold(), statement.predicate.build_definition.build_type);
    println!("  {} {}", "Subjects:".bold(), statement.subject.len());
    if verbose {
        for s in &statement.subject {
            println!("    - {} sha256={}", s.name, s.digest.sha256);
        }
        println!(
            "  {} {}..{}",
            "Run:".bold(),
            statement.predicate.run_details.metadata.started_on,
            statement.predicate.run_details.metadata.finished_on
        );
    }
    if let Some(p) = artifact {
        println!("  {} {}", "Artifact:".bold(), p.display());
    }
}
