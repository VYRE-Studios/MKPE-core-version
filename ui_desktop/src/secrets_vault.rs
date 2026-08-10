//! Secrets vault — file inventory + cryptographic protect/verify via core.

use crate::engine::{
    self, current_user, file_sha256, load_or_create_keypair, machine_id, protect_path, verify_path,
    vault_json_path, ProtectResult, VerifyResult,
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
    keypair: KeyPair,
}

impl SecretsVault {
    pub fn new() -> Self {
        let keypair = load_or_create_keypair().unwrap_or_else(|e| {
            eprintln!("MKPE vault: keypair load failed ({e}); generating ephemeral key");
            morse_kirby_core::generate_keypair()
        });
        Self {
            files: HashMap::new(),
            vault_path: vault_json_path(),
            selected_file: None,
            last_status: None,
            keypair,
        }
    }

    pub fn public_key(&self) -> &str {
        &self.keypair.public_key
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

    pub fn save_vault(&self) {
        if let Some(parent) = self.vault_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut records: Vec<&FileCreationRecord> = self.files.values().collect();
        records.sort_by(|a, b| a.file_path.cmp(&b.file_path));
        if let Ok(json) = serde_json::to_string_pretty(&records) {
            let _ = std::fs::write(&self.vault_path, json);
        }
    }

    /// Protect with core (creates `.mkpe`) and record in vault.
    pub fn protect_file(&mut self, path: &Path) -> Result<ProtectResult, String> {
        let result = protect_path(path, &self.keypair)?;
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
        };
        self.files.insert(path_str.clone(), record);
        self.selected_file = Some(path_str);
        self.last_status = Some(format!(
            "Protected → {}",
            result.sidecar.display()
        ));
        self.save_vault();
        Ok(result)
    }

    /// Re-verify a vault entry (or arbitrary path with auto sidecar).
    pub fn verify_file(&mut self, path: &Path) -> Result<VerifyResult, String> {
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
                self.last_status = Some(v.message.clone());
                self.save_vault();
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
                self.last_status = Some(format!("Verify failed: {e}"));
                self.save_vault();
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
        self.last_status = Some(format!("Startup re-verify: {ok} ok, {fail} failed"));
        self.save_vault();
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
        let _ = self.reverify_all();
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
                    let _ = self.protect_file(&path);
                }
            }
            if ui.button("Protect folder…").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Select folder to protect with MKPE")
                    .pick_folder()
                {
                    let _ = self.protect_file(&path);
                }
            }
            if ui.button("Verify selected").clicked() {
                if let Some(sel) = self.selected_file.clone() {
                    let _ = self.verify_file(Path::new(&sel));
                }
            }
            if ui.button("Verify file…").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Select protected file to verify")
                    .pick_file()
                {
                    let _ = self.verify_file(&path);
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
