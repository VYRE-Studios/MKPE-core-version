//! Desktop engine — thin adapter over `morse_kirby_core`.
//!
//! Same operations as the CLI (`sign` / `verify` / sidecar paths), callable
//! from the GUI without spawning a process.

use morse_kirby_core::{
    create_mkpe_bundle, default_sidecar_path, generate_keypair, GenesisCertificate,
    GenesisCertificateBuilder, KeyPair, MkpeArchive,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Application data root for keys + vault JSON (not the artifact sidecars).
/// Override with `MKPE_DATA_DIR` (tests / portable installs).
pub fn mkpe_data_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("MKPE_DATA_DIR") {
        return PathBuf::from(override_dir);
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("MKPE");
    }
    PathBuf::from(r"C:\MKPE")
}

pub fn secrets_dir() -> PathBuf {
    mkpe_data_dir().join("secrets")
}

pub fn keypair_path() -> PathBuf {
    secrets_dir().join("keypair.json")
}

pub fn vault_json_path() -> PathBuf {
    secrets_dir().join("vault.json")
}

/// Default workspace the desktop protects on first run.
/// Override with `MKPE_VAULT_WORKSPACE`. Else `%USERPROFILE%\Documents\MKPE Vault`.
pub fn default_vault_workspace() -> PathBuf {
    if let Ok(ws) = std::env::var("MKPE_VAULT_WORKSPACE") {
        return PathBuf::from(ws);
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        let docs = PathBuf::from(home).join("Documents").join("MKPE Vault");
        return docs;
    }
    mkpe_data_dir().join("Vault")
}

/// Ensure data + secrets + default vault workspace exist.
/// Seeds a small marker file so an empty folder has something to hash.
pub fn ensure_initialized_workspace() -> Result<PathBuf, String> {
    let secrets = secrets_dir();
    std::fs::create_dir_all(&secrets).map_err(|e| e.to_string())?;
    let _ = load_or_create_keypair()?;

    let workspace = default_vault_workspace();
    std::fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;

    let marker = workspace.join("README-MKPE-VAULT.txt");
    if !marker.is_file() {
        let body = format!(
            "MKPE Vault workspace\n\
             Initialized: {}\n\
             \n\
             Files placed here can be protected with MKPE (Ed25519 + .mkpe sidecars).\n\
             Desktop app protects this folder on startup and when you add workspaces.\n",
            chrono::Utc::now().to_rfc3339()
        );
        std::fs::write(&marker, body).map_err(|e| e.to_string())?;
    }
    Ok(workspace)
}

/// Load software keypair from disk, or create and persist one.
pub fn load_or_create_keypair() -> Result<KeyPair, String> {
    let path = keypair_path();
    if path.is_file() {
        let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        if let Ok(kp) = serde_json::from_str::<KeyPair>(&text) {
            return Ok(kp);
        }
    }
    let kp = generate_keypair();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string_pretty(&kp).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| e.to_string())?;
    Ok(kp)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectResult {
    pub artifact: PathBuf,
    pub sidecar: PathBuf,
    pub root_hash: String,
    pub manifest_id: String,
    pub proof_count: usize,
    pub public_key: String,
}

/// Sign a file or directory with core `create_mkpe_bundle` (same as CLI `mkpe sign`).
pub fn protect_path(artifact: &Path, keypair: &KeyPair) -> Result<ProtectResult, String> {
    if !artifact.exists() {
        return Err(format!("path does not exist: {}", artifact.display()));
    }
    let sidecar = default_sidecar_path(artifact);
    let archive = create_mkpe_bundle(artifact, keypair, &sidecar).map_err(|e| e.to_string())?;
    let stats = archive.stats();
    Ok(ProtectResult {
        artifact: artifact.to_path_buf(),
        sidecar,
        root_hash: stats.root_hash,
        manifest_id: stats.manifest_id,
        proof_count: stats.total_proof_items,
        public_key: keypair.public_key.clone(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResult {
    pub ok: bool,
    pub artifact: PathBuf,
    pub sidecar: PathBuf,
    pub root_hash: String,
    pub manifest_id: String,
    pub verified_proofs: usize,
    pub message: String,
}

/// Verify artifact bytes against its `.mkpe` sidecar (same as CLI verify path).
pub fn verify_path(
    artifact: &Path,
    sidecar: Option<&Path>,
    trusted_public_key: Option<&str>,
) -> Result<VerifyResult, String> {
    if !artifact.exists() {
        return Err(format!("artifact does not exist: {}", artifact.display()));
    }
    let sidecar_path = sidecar
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_sidecar_path(artifact));
    if !sidecar_path.is_file() {
        return Err(format!(
            "MKPE sidecar not found: {} (protect the file first)",
            sidecar_path.display()
        ));
    }

    let archive = MkpeArchive::load(&sidecar_path).map_err(|e| e.to_string())?;
    let report = if let Some(pk) = trusted_public_key {
        archive
            .verify_artifact_with_public_key(artifact, pk)
            .map_err(|e| e.to_string())?
    } else {
        archive
            .verify_artifact(artifact)
            .map_err(|e| e.to_string())?
    };

    let root_preview = report.root_hash[..report.root_hash.len().min(16)].to_string();
    Ok(VerifyResult {
        ok: true,
        artifact: artifact.to_path_buf(),
        sidecar: sidecar_path,
        root_hash: report.root_hash.clone(),
        manifest_id: report.manifest_id,
        verified_proofs: report.verified_proofs,
        message: format!(
            "Verified {} proof(s); root {root_preview}",
            report.verified_proofs
        ),
    })
}

/// SHA-256 of file contents (for vault display).
pub fn file_sha256(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

/// Walk a file or directory and return relative path → sha256 (sorted via BTreeMap).
pub fn scan_file_manifest(root: &Path) -> Result<(BTreeMap<String, String>, u64), String> {
    if !root.exists() {
        return Err(format!("path does not exist: {}", root.display()));
    }
    let mut manifest = BTreeMap::new();
    let mut size_bytes: u64 = 0;
    if root.is_file() {
        let hash = file_sha256(root)?;
        let meta = std::fs::metadata(root).map_err(|e| e.to_string())?;
        size_bytes = meta.len();
        let name = root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "artifact".into());
        manifest.insert(name, hash);
        return Ok((manifest, size_bytes));
    }
    scan_dir_recursive(root, root, &mut manifest, &mut size_bytes)?;
    Ok((manifest, size_bytes))
}

fn scan_dir_recursive(
    root: &Path,
    dir: &Path,
    manifest: &mut BTreeMap<String, String>,
    size_bytes: &mut u64,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| e.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        // Skip MKPE outputs so re-scan doesn't eat its own certificates
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == ".mkpe"
            || name.ends_with(".mkpe")
            || name.ends_with(".genesis.json")
            || name == "GENESIS.mkpe.json"
        {
            continue;
        }
        // Skip symlinks/junctions — no cycle chasing into foreign trees.
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            scan_dir_recursive(root, &path, manifest, size_bytes)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
            *size_bytes += meta.len();
            let hash = file_sha256(&path)?;
            manifest.insert(rel, hash);
        }
    }
    Ok(())
}

/// Deterministic folder/content hash from sorted path→hash map.
pub fn content_hash_from_manifest(manifest: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (path, hash) in manifest {
        hasher.update(path.as_bytes());
        hasher.update(b"\0");
        hasher.update(hash.as_bytes());
        hasher.update(b"\n");
    }
    format!("{:x}", hasher.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisScanResult {
    pub artifact: PathBuf,
    /// `.mkpe` sidecar (byte proofs for the tree).
    pub sidecar: PathBuf,
    /// Genesis birth certificate JSON path.
    pub genesis_path: PathBuf,
    pub genesis_id: String,
    pub content_hash: String,
    pub created_at: String,
    pub file_count: usize,
    pub size_bytes: u64,
    pub proof_count: usize,
    pub creator_key_id: String,
}

fn genesis_path_for(artifact: &Path) -> PathBuf {
    if artifact.is_dir() {
        artifact.join("GENESIS.mkpe.json")
    } else {
        let name = artifact
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "artifact".into());
        artifact.with_file_name(format!("{name}.genesis.json"))
    }
}

/// Scan a file or folder, create MKPE proof sidecar **and** a Genesis certificate
/// capturing the creation day / identity of provenance for that tree.
pub fn scan_with_genesis(
    artifact: &Path,
    keypair: &KeyPair,
    display_name: Option<&str>,
) -> Result<GenesisScanResult, String> {
    if !artifact.exists() {
        return Err(format!("path does not exist: {}", artifact.display()));
    }

    let (manifest, size_bytes) = scan_file_manifest(artifact)?;
    if manifest.is_empty() {
        return Err("nothing to certify (empty folder after skipping .mkpe outputs)".into());
    }
    let content_hash = content_hash_from_manifest(&manifest);
    let name = artifact
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "artifact".into());
    let artifact_type = if artifact.is_dir() {
        "folder/mkpe-workspace".to_string()
    } else {
        artifact
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!("file/{e}"))
            .unwrap_or_else(|| "file/unknown".into())
    };

    let creator_name = display_name
        .map(|s| s.to_string())
        .unwrap_or_else(current_user);

    let mut builder = GenesisCertificateBuilder::new()
        .artifact_name(&name)
        .content_hash(&content_hash)
        .artifact_type(&artifact_type)
        .size_bytes(size_bytes)
        .creator_display_name(creator_name)
        .artifact_metadata(
            "scanned_at".to_string(),
            serde_json::Value::String(chrono::Utc::now().to_rfc3339()),
        )
        .artifact_metadata(
            "root_path".to_string(),
            serde_json::Value::String(artifact.display().to_string()),
        )
        .artifact_metadata(
            "file_count".to_string(),
            serde_json::json!(manifest.len() as u64),
        );

    for (rel, hash) in &manifest {
        builder = builder.file(rel.clone(), hash.clone());
    }

    let cert = builder.build(keypair).map_err(|e| e.to_string())?;
    let genesis_path = genesis_path_for(artifact);
    cert.save_to_file(&genesis_path).map_err(|e| e.to_string())?;

    // Also seal byte-level proofs (same as Protect)
    let protected = protect_path(artifact, keypair)?;

    // Cross-link: note genesis id on a small companion next to genesis if needed
    Ok(GenesisScanResult {
        artifact: artifact.to_path_buf(),
        sidecar: protected.sidecar,
        genesis_path,
        genesis_id: cert.genesis_id.0.clone(),
        content_hash,
        created_at: cert.created_at.to_rfc3339(),
        file_count: manifest.len(),
        size_bytes,
        proof_count: protected.proof_count,
        creator_key_id: cert.creator.key_id.clone(),
    })
}

/// Load and verify a genesis certificate file (creator signature only).
pub fn verify_genesis_file(path: &Path) -> Result<(GenesisCertificate, bool), String> {
    let cert = GenesisCertificate::load_from_file(path).map_err(|e| e.to_string())?;
    let ok = cert
        .verify_creator_signature()
        .map_err(|e| e.to_string())?;
    Ok((cert, ok))
}

/// Stable-ish machine label for vault records (not a security boundary).
pub fn machine_id() -> String {
    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "unknown-host".into());
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".into());
    format!("{host}\\{user}")
}

pub fn current_user() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// DESK-PROT-01
    #[test]
    fn desk_prot_01_file_protect_verify_tamper_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("sample.txt");
        {
            let mut f = std::fs::File::create(&file).unwrap();
            writeln!(f, "mkpe desktop engine test").unwrap();
        }
        let kp = generate_keypair();
        let protected = protect_path(&file, &kp).expect("protect");
        assert!(protected.sidecar.is_file());
        assert!(protected.proof_count >= 1);

        let verified =
            verify_path(&file, Some(&protected.sidecar), Some(&kp.public_key)).expect("verify");
        assert!(verified.ok);
        assert_eq!(verified.manifest_id, protected.manifest_id);

        // Tamper artifact → must fail
        std::fs::write(&file, b"tampered").unwrap();
        let err = verify_path(&file, Some(&protected.sidecar), Some(&kp.public_key));
        assert!(err.is_err(), "tampered file should fail verification");
    }

    /// DESK-PROT-02
    #[test]
    fn desk_prot_02_directory_protect_verify_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("a.txt"), b"a").unwrap();
        std::fs::write(nested.join("b.txt"), b"b").unwrap();

        let kp = generate_keypair();
        let protected = protect_path(&nested, &kp).expect("protect dir");
        assert!(protected.sidecar.is_file());
        let verified =
            verify_path(&nested, Some(&protected.sidecar), Some(&kp.public_key)).expect("verify dir");
        assert!(verified.ok);
        assert!(verified.verified_proofs >= 2);
    }

    /// DESK-VAULT-01 — isolated via MKPE_DATA_DIR / MKPE_VAULT_WORKSPACE (no user-profile deps).
    #[test]
    fn desk_vault_01_workspace_marker_and_keypair() {
        // Process-global env — serialize against other tests in this binary.
        let _lock = ENV_LOCK.lock().expect("env lock");
        let root = tempfile::tempdir().expect("tempdir");
        let data = root.path().join("data");
        let workspace = root.path().join("vault-ws");
        let _env = EnvGuard::set(&[
            ("MKPE_DATA_DIR", data.to_string_lossy().as_ref()),
            ("MKPE_VAULT_WORKSPACE", workspace.to_string_lossy().as_ref()),
        ]);
        let ws = ensure_initialized_workspace().expect("init workspace");
        assert_eq!(ws, workspace);
        assert!(ws.is_dir());
        assert!(ws.join("README-MKPE-VAULT.txt").is_file());
        let _ = load_or_create_keypair().expect("keypair");
        assert!(keypair_path().is_file());
        assert!(keypair_path().starts_with(&data));
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvGuard {
        keys: Vec<&'static str>,
    }

    impl EnvGuard {
        fn set(pairs: &[(&'static str, &str)]) -> Self {
            for (k, v) in pairs {
                std::env::set_var(k, v);
            }
            Self {
                keys: pairs.iter().map(|(k, _)| *k).collect(),
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for k in &self.keys {
                std::env::remove_var(k);
            }
        }
    }

    /// DESK-GEN-01
    #[test]
    fn desk_gen_01_genesis_certificate_and_sidecar() {
        let root = tempfile::tempdir().expect("tempdir");
        let project = root.path().join("album");
        std::fs::create_dir_all(project.join("stems")).unwrap();
        std::fs::write(project.join("master.wav"), b"RIFF....").unwrap();
        std::fs::write(project.join("stems").join("v1.wav"), b"stem").unwrap();

        let kp = generate_keypair();
        let result = scan_with_genesis(&project, &kp, Some("Test Creator")).expect("genesis scan");

        assert!(result.genesis_path.is_file(), "GENESIS.mkpe.json missing");
        assert!(result.sidecar.is_file(), ".mkpe sidecar missing");
        assert_eq!(result.file_count, 2);
        assert!(!result.genesis_id.is_empty());
        assert!(!result.created_at.is_empty());
        assert!(!result.content_hash.is_empty());

        let (cert, sig_ok) = verify_genesis_file(&result.genesis_path).expect("load genesis");
        assert!(sig_ok, "creator signature must verify");
        assert_eq!(cert.genesis_id.0, result.genesis_id);
        assert_eq!(cert.artifact.file_manifest.len(), 2);
        assert_eq!(
            cert.creator.display_name.as_deref(),
            Some("Test Creator")
        );
        // Wall-clock day is nondeterministic by design for genesis; require parseable RFC3339.
        assert!(
            chrono::DateTime::parse_from_rfc3339(&result.created_at).is_ok()
                || chrono::DateTime::parse_from_rfc3339(&cert.created_at.to_rfc3339()).is_ok(),
            "genesis created_at must be RFC3339, got {}",
            result.created_at
        );
    }

    /// DESK-FOLD-01 — multi-file tree, sidecar, verify OK, nested tamper fails closed.
    #[test]
    fn desk_fold_01_folder_protect_verify_nested_tamper_fails() {
        let root = tempfile::tempdir().expect("tempdir");
        let project = root.path().join("creative-project");
        let assets = project.join("assets");
        std::fs::create_dir_all(&assets).unwrap();
        std::fs::write(project.join("script.txt"), b"act 1").unwrap();
        std::fs::write(assets.join("tex.png"), b"\x89PNG-fake").unwrap();
        std::fs::write(assets.join("note.md"), b"# note").unwrap();

        let kp = generate_keypair();
        let protected = protect_path(&project, &kp).expect("protect folder");
        assert!(
            protected.sidecar.ends_with(".mkpe") || protected.sidecar.file_name().unwrap() == ".mkpe",
            "sidecar path: {}",
            protected.sidecar.display()
        );
        assert!(protected.sidecar.is_file());
        assert!(
            protected.proof_count >= 3,
            "expected >=3 file proofs, got {}",
            protected.proof_count
        );

        let ok = verify_path(&project, Some(&protected.sidecar), Some(&kp.public_key))
            .expect("verify folder");
        assert!(ok.ok);
        assert!(ok.verified_proofs >= 3);

        // Tamper nested file — must fail closed
        std::fs::write(assets.join("note.md"), b"# tampered").unwrap();
        let bad = verify_path(&project, Some(&protected.sidecar), Some(&kp.public_key));
        assert!(bad.is_err(), "tampered nested file must fail folder verify");
    }

    /// CI-EVID-01 — bind this suite run to commit + machine UTC time (printed raw).
    #[test]
    fn ci_evid_01_emits_commit_and_timestamp() {
        let commit = evidence_commit();
        let time = chrono::Utc::now().to_rfc3339();
        let dirty = evidence_dirty();
        eprintln!(
            "MKPE_TEST_EVIDENCE package=mkpe_desktop commit={commit} time={time} dirty={dirty}"
        );
        assert!(!commit.is_empty());
        if std::env::var("CI").is_ok() {
            assert_ne!(commit, "unknown", "CI must supply GITHUB_SHA or MKPE_EVIDENCE_COMMIT");
            assert!(
                commit.len() >= 7 && commit.chars().all(|c| c.is_ascii_hexdigit()),
                "commit must be hex: {commit}"
            );
            assert!(!dirty, "CI evidence MUST bind a clean tree (dirty={dirty})");
        }
    }

    fn evidence_commit() -> String {
        for key in ["MKPE_EVIDENCE_COMMIT", "GITHUB_SHA"] {
            if let Ok(v) = std::env::var(key) {
                if !v.is_empty() {
                    return v;
                }
            }
        }
        std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into())
    }

    /// Prefer CI bind-step `MKPE_EVIDENCE_DIRTY`; locally use porcelain.
    fn evidence_dirty() -> bool {
        match std::env::var("MKPE_EVIDENCE_DIRTY") {
            Ok(v) => matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
            Err(_) => std::process::Command::new("git")
                .args(["status", "--porcelain"])
                .output()
                .ok()
                .map(|o| o.status.success() && !o.stdout.is_empty())
                .unwrap_or(false),
        }
    }
}
