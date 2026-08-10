//! Desktop engine — thin adapter over `morse_kirby_core`.
//!
//! Same operations as the CLI (`sign` / `verify` / sidecar paths), callable
//! from the GUI without spawning a process.

use morse_kirby_core::{
    create_mkpe_bundle, default_sidecar_path, generate_keypair, KeyPair, MkpeArchive,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Application data root for keys + vault JSON (not the artifact sidecars).
pub fn mkpe_data_dir() -> PathBuf {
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
/// `%USERPROFILE%\Documents\MKPE Vault` (falls back under LOCALAPPDATA).
pub fn default_vault_workspace() -> PathBuf {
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

    #[test]
    fn protect_and_verify_file_roundtrip() {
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

    #[test]
    fn protect_directory_roundtrip() {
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

    #[test]
    fn ensure_initialized_workspace_creates_marker() {
        // Uses real user dirs; only checks that call succeeds and marker exists.
        let ws = ensure_initialized_workspace().expect("init workspace");
        assert!(ws.is_dir());
        assert!(ws.join("README-MKPE-VAULT.txt").is_file());
        let _ = load_or_create_keypair().expect("keypair");
        assert!(keypair_path().is_file());
    }
}
