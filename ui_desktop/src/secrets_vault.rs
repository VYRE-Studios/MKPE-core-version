//! Secrets vault — file inventory + cryptographic protect/verify via core.

use crate::engine::{
    self, current_user, file_sha256, load_or_create_keypair, machine_id, protect_path,
    scan_with_genesis, verify_path, vault_json_path, GenesisScanResult, ProtectResult,
    VerifyResult,
};
use eframe::egui;
use morse_kirby_core::KeyPair;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCreationRecord {
    pub file_path: String,
    pub file_type: String,
    pub created_at: String,
    pub created_by: String,
    pub machine_id: String,
    pub trust_level: TrustLevel,
    pub hash: String,
    pub provenance_chain: Vec<String>,
    pub verification_status: VerificationStatus,
    pub signature: Option<String>,
    pub public_key: Option<String>,
    pub signature_timestamp: Option<String>,
    pub proof_bundle_id: Option<String>,
    /// Path to the `.mkpe` sidecar produced by core.
    pub sidecar_path: Option<String>,
    pub root_hash: Option<String>,
    pub last_message: Option<String>,
    /// Path to GENESIS.mkpe.json birth certificate (if created).
    #[serde(default)]
    pub genesis_path: Option<String>,
    #[serde(default)]
    pub genesis_id: Option<String>,
    #[serde(default)]
    pub genesis_created_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TrustLevel {
    Untrusted,
    Basic,
    Trusted,
    HighTrust,
    Verified,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum VerificationStatus {
    Pending,
    Verified,
    Failed,
    Warning,
}

pub struct SecretsVault {
    pub files: HashMap<String, FileCreationRecord>,
    pub vault_path: PathBuf,
    pub selected_file: Option<String>,
    pub last_status: Option<String>,
    /// LAW-08: when true, crypto ops MUST fail — no silent ephemeral-key default.
    degraded: bool,
    keypair: KeyPair,
}

impl SecretsVault {
    pub fn new() -> Self {
        match load_or_create_keypair() {
            Ok(keypair) => Self {
                files: HashMap::new(),
                vault_path: vault_json_path(),
                selected_file: None,
                last_status: None,
                degraded: false,
                keypair,
            },
            Err(e) => {
                let msg = format!(
                    "Keypair load/create failed: {e}. Protect/verify disabled until key is available."
                );
                eprintln!("MKPE vault: {msg}");
                // Placeholder key is never used for protect/verify while degraded.
                Self {
                    files: HashMap::new(),
                    vault_path: vault_json_path(),
                    selected_file: None,
                    last_status: Some(msg),
                    degraded: true,
                    keypair: morse_kirby_core::generate_keypair(),
                }
            }
        }
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    pub fn public_key(&self) -> &str {
        &self.keypair.public_key
    }

    fn require_ready(&self) -> Result<(), String> {
        if self.degraded {
            return Err(self.last_status.clone().unwrap_or_else(|| {
                "Vault degraded: keypair unavailable (LAW-08: no ephemeral fallback)".into()
            }));
        }
        Ok(())
    }

    pub fn load_vault(&mut self) {
        if let Ok(content) = std::fs::read_to_string(&self.vault_path) {
            if let Ok(records) = serde_json::from_str::<Vec<FileCreationRecord>>(&content) {
                self.files.clear();
                for record in records {
                    self.files.insert(record.file_path.clone(), record);
                }
            }
        }
    }

    /// Persist vault inventory. DESK-IO-01: I/O failure MUST return Err (no silent drop).
    pub fn save_vault(&self) -> Result<(), String> {
        if let Some(parent) = self.vault_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("vault dir create {}: {e}", parent.display())
            })?;
        }
        let mut records: Vec<&FileCreationRecord> = self.files.values().collect();
        records.sort_by(|a, b| a.file_path.cmp(&b.file_path));
        let json = serde_json::to_string_pretty(&records)
            .map_err(|e| format!("vault serialize: {e}"))?;
        std::fs::write(&self.vault_path, json).map_err(|e| {
            format!("vault write {}: {e}", self.vault_path.display())
        })?;
        Ok(())
    }

    /// Protect with core (creates `.mkpe`) and record in vault.
    pub fn protect_file(&mut self, path: &Path) -> Result<ProtectResult, String> {
        self.require_ready()?;
        let result = match protect_path(path, &self.keypair) {
            Ok(r) => r,
            Err(e) => {
                self.last_status = Some(format!("Protect failed: {e}"));
                return Err(e);
            }
        };
        let hash = if path.is_file() {
            file_sha256(path).unwrap_or_else(|_| "n/a".into())
        } else {
            result.root_hash.clone()
        };
        let path_str = path.display().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let record = FileCreationRecord {
            file_path: path_str.clone(),
            file_type: detect_file_type(&path_str),
            created_at: now.clone(),
            created_by: current_user(),
            machine_id: machine_id(),
            trust_level: TrustLevel::Verified,
            hash,
            provenance_chain: vec![
                "MKPE_PROTECT".into(),
                format!("sidecar:{}", result.sidecar.display()),
            ],
            verification_status: VerificationStatus::Verified,
            signature: Some(result.root_hash.clone()),
            public_key: Some(result.public_key.clone()),
            signature_timestamp: Some(now),
            proof_bundle_id: Some(result.manifest_id.clone()),
            sidecar_path: Some(result.sidecar.display().to_string()),
            root_hash: Some(result.root_hash.clone()),
            last_message: Some(format!(
                "Protected: {} proof(s), sidecar {}",
                result.proof_count,
                result.sidecar.display()
            )),
            genesis_path: None,
            genesis_id: None,
            genesis_created_at: None,
        };
        self.files.insert(path_str.clone(), record);
        self.selected_file = Some(path_str.clone());
        if let Err(e) = self.save_vault() {
            self.files.remove(&path_str);
            self.selected_file = None;
            return Err(format!("Vault persist failed: {e}"));
        }
        self.last_status = Some(format!(
            "Protected → {}",
            result.sidecar.display()
        ));
        Ok(result)
    }

    /// Scan folder/file: byte proofs + Genesis birth certificate (day provenance began).
    pub fn genesis_scan(&mut self, path: &Path) -> Result<GenesisScanResult, String> {
        self.require_ready()?;
        let display = current_user();
        let result = scan_with_genesis(path, &self.keypair, Some(&display))?;
        let path_str = path.display().to_string();
        let hash = result.content_hash.clone();
        let now = result.created_at.clone();
        let record = FileCreationRecord {
            file_path: path_str.clone(),
            file_type: if path.is_dir() {
                "Directory".into()
            } else {
                detect_file_type(&path_str)
            },
            created_at: now.clone(),
            created_by: display,
            machine_id: machine_id(),
            trust_level: TrustLevel::Verified,
            hash,
            provenance_chain: vec![
                "MKPE_GENESIS".into(),
                format!("genesis_id:{}", result.genesis_id),
                format!("genesis_day:{}", &result.created_at[..result.created_at.len().min(10)]),
                format!("sidecar:{}", result.sidecar.display()),
            ],
            verification_status: VerificationStatus::Verified,
            signature: Some(result.content_hash.clone()),
            public_key: Some(self.keypair.public_key.clone()),
            signature_timestamp: Some(now),
            proof_bundle_id: Some(result.genesis_id.clone()),
            sidecar_path: Some(result.sidecar.display().to_string()),
            root_hash: Some(result.content_hash.clone()),
            last_message: Some(format!(
                "Genesis {} · {} files · born {}",
                result.genesis_id, result.file_count, result.created_at
            )),
            genesis_path: Some(result.genesis_path.display().to_string()),
            genesis_id: Some(result.genesis_id.clone()),
            genesis_created_at: Some(result.created_at.clone()),
        };
        self.files.insert(path_str.clone(), record);
        self.selected_file = Some(path_str.clone());
        if let Err(e) = self.save_vault() {
            self.files.remove(&path_str);
            self.selected_file = None;
            return Err(format!("Vault persist failed: {e}"));
        }
        self.last_status = Some(format!(
            "Genesis certificate written → {} (id {})",
            result.genesis_path.display(),
            result.genesis_id
        ));
        Ok(result)
    }

    /// Re-verify a vault entry (or arbitrary path with auto sidecar).
    pub fn verify_file(&mut self, path: &Path) -> Result<VerifyResult, String> {
        self.require_ready()?;
        let path_str = path.display().to_string();
        let sidecar = self
            .files
            .get(&path_str)
            .and_then(|r| r.sidecar_path.as_ref())
            .map(PathBuf::from);
        let trusted = self
            .files
            .get(&path_str)
            .and_then(|r| r.public_key.as_deref())
            .or(Some(self.keypair.public_key.as_str()));

        match verify_path(path, sidecar.as_deref(), trusted) {
            Ok(v) => {
                if let Some(rec) = self.files.get_mut(&path_str) {
                    rec.verification_status = VerificationStatus::Verified;
                    rec.trust_level = TrustLevel::Verified;
                    rec.root_hash = Some(v.root_hash.clone());
                    rec.last_message = Some(v.message.clone());
                    rec.provenance_chain
                        .push(format!("VERIFIED:{}", chrono::Utc::now().to_rfc3339()));
                }
                self.save_vault()
                    .map_err(|pe| format!("Verify ok but vault persist failed: {pe}"))?;
                self.last_status = Some(v.message.clone());
                Ok(v)
            }
            Err(e) => {
                if let Some(rec) = self.files.get_mut(&path_str) {
                    rec.verification_status = VerificationStatus::Failed;
                    rec.trust_level = TrustLevel::Untrusted;
                    rec.last_message = Some(e.clone());
                    rec.provenance_chain
                        .push(format!("VERIFY_FAILED:{}", chrono::Utc::now().to_rfc3339()));
                }
                // Persist failure status when possible; never swallow the verify error.
                if let Err(pe) = self.save_vault() {
                    self.last_status =
                        Some(format!("Verify failed: {e}; vault persist also failed: {pe}"));
                } else {
                    self.last_status = Some(format!("Verify failed: {e}"));
                }
                Err(e)
            }
        }
    }

    /// Legacy name used by UI — now full core protect.
    pub fn add_file_creation(&mut self, file_path: String, _created_by: String) {
        let path = PathBuf::from(&file_path);
        match self.protect_file(&path) {
            Ok(_) => {}
            Err(e) => {
                self.last_status = Some(format!("Protect failed: {e}"));
            }
        }
    }

    /// Re-verify every vault entry that still has a path + sidecar on disk.
    /// Returns (ok_count, fail_count).
    pub fn reverify_all(&mut self) -> (usize, usize) {
        let paths: Vec<String> = self.files.keys().cloned().collect();
        let mut ok = 0usize;
        let mut fail = 0usize;
        for p in paths {
            let path = PathBuf::from(&p);
            if !path.exists() {
                if let Some(rec) = self.files.get_mut(&p) {
                    rec.verification_status = VerificationStatus::Warning;
                    rec.last_message = Some("Path missing on disk".into());
                }
                fail += 1;
                continue;
            }
            match self.verify_file(&path) {
                Ok(_) => ok += 1,
                Err(_) => fail += 1,
            }
        }
        if let Err(e) = self.save_vault() {
            self.last_status = Some(format!(
                "Startup re-verify: {ok} ok, {fail} failed; vault persist failed: {e}"
            ));
        } else {
            self.last_status = Some(format!("Startup re-verify: {ok} ok, {fail} failed"));
        }
        (ok, fail)
    }

    /// First-run / launch: ensure key + default workspace, protect it, re-check vault.
    pub fn bootstrap(&mut self) -> Result<PathBuf, String> {
        let workspace = engine::ensure_initialized_workspace()?;
        // Always (re)protect the default workspace so sidecar stays current.
        match self.protect_file(&workspace) {
            Ok(r) => {
                self.last_status = Some(format!(
                    "Vault ready: {} (sidecar {})",
                    workspace.display(),
                    r.sidecar.display()
                ));
            }
            Err(e) => {
                self.last_status = Some(format!(
                    "Vault workspace exists but protect failed: {e}"
                ));
                return Err(e);
            }
        }
        let (ok, fail) = self.reverify_all();
        if let Some(status) = &self.last_status {
            if status.contains("vault persist failed") {
                return Err(status.clone());
            }
        }
        let _ = (ok, fail);
        Ok(workspace)
    }

    pub fn show_vault_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("MKPE Vault (core-backed)");
        ui.label(
            egui::RichText::new(format!(
                "Key file: {} · pubkey {}…",
                engine::keypair_path().display(),
                &self.public_key()[..self.public_key().len().min(12)]
            ))
            .size(11.0)
            .color(egui::Color32::GRAY),
        );
        if let Some(status) = &self.last_status {
            ui.colored_label(egui::Color32::from_rgb(100, 220, 180), status);
        }
        ui.separator();

        let total = self.files.len();
        let verified = self
            .files
            .values()
            .filter(|f| f.verification_status == VerificationStatus::Verified)
            .count();
        ui.horizontal(|ui| {
            ui.label(format!("Entries: {total}"));
            ui.label(format!("Verified: {verified}"));
        });
        ui.separator();

        ui.horizontal(|ui| {
            if ui.button("Protect file…").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Select file to protect with MKPE")
                    .pick_file()
                {
                    // DESK-IO-02: surface Result — never discard.
                    if let Err(e) = self.protect_file(&path) {
                        self.last_status = Some(format!("Protect failed: {e}"));
                    }
                }
            }
            if ui.button("Protect folder…").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Select folder to protect with MKPE")
                    .pick_folder()
                {
                    if let Err(e) = self.protect_file(&path) {
                        self.last_status = Some(format!("Protect failed: {e}"));
                    }
                }
            }
            if ui.button("Verify selected").clicked() {
                if let Some(sel) = self.selected_file.clone() {
                    if let Err(e) = self.verify_file(Path::new(&sel)) {
                        self.last_status = Some(format!("Verify failed: {e}"));
                    }
                }
            }
            if ui.button("Verify file…").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Select protected file to verify")
                    .pick_file()
                {
                    if let Err(e) = self.verify_file(&path) {
                        self.last_status = Some(format!("Verify failed: {e}"));
                    }
                }
            }
        });
        ui.separator();

        // Collect keys to avoid borrow issues while selecting
        let mut rows: Vec<(String, String, TrustLevel, VerificationStatus)> = self
            .files
            .iter()
            .map(|(p, r)| {
                (
                    p.clone(),
                    r.file_type.clone(),
                    r.trust_level.clone(),
                    r.verification_status.clone(),
                )
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));

        egui::ScrollArea::vertical()
            .max_height(220.0)
            .show(ui, |ui| {
                for (path, ftype, trust, status) in rows {
                    let is_selected = self.selected_file.as_ref() == Some(&path);
                    let trust_icon = match trust {
                        TrustLevel::Verified => "[V]",
                        TrustLevel::HighTrust => "[H]",
                        TrustLevel::Trusted => "[T]",
                        TrustLevel::Basic => "[B]",
                        TrustLevel::Untrusted => "[U]",
                    };
                    let status_icon = match status {
                        VerificationStatus::Verified => "ok",
                        VerificationStatus::Pending => "..",
                        VerificationStatus::Failed => "FAIL",
                        VerificationStatus::Warning => "warn",
                    };
                    let name = Path::new(&path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&path);
                    if ui
                        .selectable_label(
                            is_selected,
                            format!("{trust_icon} {status_icon} {ftype} — {name}"),
                        )
                        .clicked()
                    {
                        self.selected_file = Some(path);
                    }
                }
            });

        ui.separator();
        if let Some(selected_path) = self.selected_file.clone() {
            if let Some(record) = self.files.get(&selected_path) {
                ui.group(|ui| {
                    ui.heading("Details");
                    ui.label(format!("Path: {selected_path}"));
                    ui.label(format!("Type: {}", record.file_type));
                    ui.label(format!("By: {} @ {}", record.created_by, record.machine_id));
                    ui.label(format!("When: {}", record.created_at));
                    ui.label(format!("Hash: {}", record.hash));
                    if let Some(rh) = &record.root_hash {
                        ui.label(format!("Root: {rh}"));
                    }
                    if let Some(sc) = &record.sidecar_path {
                        ui.label(format!("Sidecar: {sc}"));
                    }
                    if let Some(mid) = &record.proof_bundle_id {
                        ui.label(format!("Manifest: {mid}"));
                    }
                    if let Some(msg) = &record.last_message {
                        ui.colored_label(egui::Color32::LIGHT_BLUE, msg);
                    }
                    if let Some(gid) = &record.genesis_id {
                        ui.colored_label(
                            egui::Color32::from_rgb(80, 240, 200),
                            format!("Genesis ID: {gid}"),
                        );
                    }
                    if let Some(gday) = &record.genesis_created_at {
                        ui.label(format!("Genesis day: {gday}"));
                    }
                    if let Some(gp) = &record.genesis_path {
                        ui.label(format!("Genesis cert: {gp}"));
                    }
                    ui.label(format!("Chain: {:?}", record.provenance_chain));
                });
            }
        }
    }
}

fn detect_file_type(file_path: &str) -> String {
    if Path::new(file_path).is_dir() {
        return "Directory".into();
    }
    Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| match e.to_lowercase().as_str() {
            "dcx" => "Document Container".into(),
            "pdf" => "PDF Document".into(),
            "rs" => "Rust Source".into(),
            "exe" => "Executable".into(),
            "mkpe" => "MKPE Bundle".into(),
            other => format!(".{other}"),
        })
        .unwrap_or_else(|| "File".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use morse_kirby_core::generate_keypair;

    fn test_vault(vault_path: PathBuf) -> SecretsVault {
        SecretsVault {
            files: HashMap::new(),
            vault_path,
            selected_file: None,
            last_status: None,
            degraded: false,
            keypair: generate_keypair(),
        }
    }

    /// DESK-KEY-01: degraded vault MUST refuse protect (no silent ephemeral signing).
    #[test]
    fn desk_key_01_degraded_vault_refuses_protect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut v = SecretsVault {
            files: HashMap::new(),
            vault_path: dir.path().join("vault.json"),
            selected_file: None,
            last_status: Some("Keypair load/create failed: simulated".into()),
            degraded: true,
            keypair: generate_keypair(),
        };
        let file = dir.path().join("x.txt");
        std::fs::write(&file, b"x").unwrap();
        let err = v
            .protect_file(&file)
            .expect_err("degraded vault must refuse protect");
        assert!(
            err.contains("degraded") || err.contains("Keypair"),
            "expected degraded/keypair error, got: {err}"
        );
    }

    /// DESK-IO-01: vault write failure MUST return Err (no silent drop).
    #[test]
    fn desk_io_01_save_vault_reports_write_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("blocked");
        std::fs::write(&blocker, b"not-a-directory").unwrap();
        let vault_path = blocker.join("vault.json");
        let v = test_vault(vault_path);
        let err = v
            .save_vault()
            .expect_err("must fail when vault parent path is a file");
        assert!(
            err.contains("vault"),
            "error should name the vault path: {err}"
        );
    }

    /// DESK-IO-02: protect failure MUST populate last_status (UI/read path).
    #[test]
    fn desk_io_02_protect_failure_sets_last_status() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut v = test_vault(dir.path().join("vault.json"));
        let missing = dir.path().join("no-such-file.bin");
        let err = v
            .protect_file(&missing)
            .expect_err("missing path must fail protect");
        let status = v.last_status.expect("last_status must be set on protect Err");
        assert!(
            status.contains("Protect failed"),
            "expected Protect failed in status, got: {status}; err={err}"
        );
    }
}
