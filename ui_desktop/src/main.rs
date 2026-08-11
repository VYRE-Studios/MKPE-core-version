//! MKPE Desktop — local protect / verify UI over `morse_kirby_core`.
// #![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use std::collections::VecDeque;
use std::path::PathBuf;

mod engine;
mod secrets_vault;
use secrets_vault::SecretsVault;

// mod encryption;
// use encryption::EncryptionManager;

mod crash_handler;

#[derive(serde::Deserialize, serde::Serialize, Clone)]
struct LogEntry {
    timestamp_utc: String,
    action: String,
    status: String,
    file: String,
    details: String,
}

struct MkpeApp {
    // Core state
    service_running: bool,
    files_protected: usize,
    last_protection_scan: String,
    
    // Protected folders
    protected_folders: Vec<String>,
    new_folder_input: String,
    show_add_dialog: bool,
    
    // Activity
    recent_activity: VecDeque<String>,
    threat_log: Vec<String>,
    
    // UI state
    last_refresh: std::time::Instant,
    config_path: PathBuf,
    selected_tab: Tab,
    protection_status: ProtectionStatus,
    user_manual_override: bool,
    /// Seconds since start — drives status-ring animation.
    anim_t0: std::time::Instant,
    /// Brief action feedback under the primary buttons (message, success?, when).
    action_flash: Option<(String, bool, std::time::Instant)>,
    
    // Secrets vault
    secrets_vault: SecretsVault,
}

#[derive(PartialEq)]
enum Tab {
    Protection,
    Folders,
    Activity,
    Vault,
}

#[derive(PartialEq)]
enum ProtectionStatus {
    Secure,
    Scanning,
    ThreatDetected,
    Offline,
}

impl Default for MkpeApp {
    fn default() -> Self {
        // Prefer ProgramData (service-compatible); fall back to LOCALAPPDATA.
        let config_path = {
            let pd = PathBuf::from(r"C:\ProgramData\MKPE\config.json");
            if pd.parent().map(|p| std::fs::create_dir_all(p).is_ok()).unwrap_or(false) {
                pd
            } else {
                engine::mkpe_data_dir().join("config.json")
            }
        };
        let mut app = Self {
            service_running: false,
            files_protected: 0,
            last_protection_scan: "Never".to_string(),
            protected_folders: Vec::new(),
            new_folder_input: String::new(),
            show_add_dialog: false,
            recent_activity: VecDeque::with_capacity(100),
            threat_log: Vec::new(),
            last_refresh: std::time::Instant::now(),
            config_path,
            selected_tab: Tab::Protection,
            protection_status: ProtectionStatus::Offline,
            user_manual_override: false,
            anim_t0: std::time::Instant::now(),
            action_flash: None,
            secrets_vault: SecretsVault::new(),
        };
        app.load_config();
        app.refresh_logs();
        app.secrets_vault.load_vault();
        app.bootstrap_protection();
        app
    }
}

impl MkpeApp {
    fn flash(&mut self, msg: impl Into<String>, ok: bool) {
        let m = msg.into();
        self.action_flash = Some((m.clone(), ok, std::time::Instant::now()));
        self.recent_activity.push_front(m);
        if self.recent_activity.len() > 50 {
            self.recent_activity.truncate(50);
        }
    }

    fn status_palette(&self) -> (egui::Color32, egui::Color32, &'static str) {
        // (core glow, secondary highlight, label)
        match self.protection_status {
            ProtectionStatus::Secure => (
                egui::Color32::from_rgb(0, 210, 255),
                egui::Color32::from_rgb(40, 255, 200),
                "PROTECTED",
            ),
            ProtectionStatus::Scanning => (
                egui::Color32::from_rgb(255, 190, 70),
                egui::Color32::from_rgb(255, 230, 140),
                "SCANNING",
            ),
            ProtectionStatus::ThreatDetected => (
                egui::Color32::from_rgb(255, 70, 90),
                egui::Color32::from_rgb(255, 140, 100),
                "ATTENTION",
            ),
            ProtectionStatus::Offline => (
                egui::Color32::from_rgb(120, 120, 140),
                egui::Color32::from_rgb(90, 90, 110),
                "OFFLINE",
            ),
        }
    }

    /// Real work: re-protect every workspace + re-verify vault inventory.
    fn run_full_rescan(&mut self) {
        self.protection_status = ProtectionStatus::Scanning;
        self.user_manual_override = true;
        self.flash("Rescan: protecting workspaces and verifying vault…", true);

        let folders: Vec<String> = self.protected_folders.clone();
        let mut protect_ok = 0usize;
        let mut protect_fail = 0usize;
        for folder in &folders {
            let path = PathBuf::from(folder);
            if !path.exists() {
                protect_fail += 1;
                self.threat_log
                    .push(format!("Missing workspace: {folder}"));
                continue;
            }
            match self.secrets_vault.protect_file(&path) {
                Ok(_) => protect_ok += 1,
                Err(e) => {
                    protect_fail += 1;
                    self.threat_log.push(format!("Protect {folder}: {e}"));
                }
            }
        }

        let (v_ok, v_fail) = self.secrets_vault.reverify_all();
        self.files_protected = self.secrets_vault.files.len();
        self.last_protection_scan = chrono::Local::now().format("%H:%M:%S").to_string();

        if protect_fail == 0 && v_fail == 0 && (protect_ok > 0 || v_ok > 0) {
            self.protection_status = ProtectionStatus::Secure;
            self.flash(
                format!(
                    "Rescan complete: {protect_ok} workspace(s) sealed, {v_ok} verified, 0 failures"
                ),
                true,
            );
        } else if protect_ok == 0 && v_ok == 0 {
            self.protection_status = ProtectionStatus::Offline;
            self.flash(
                format!("Rescan found nothing healthy (fail protect={protect_fail} verify={v_fail})"),
                false,
            );
        } else {
            self.protection_status = ProtectionStatus::ThreatDetected;
            self.flash(
                format!(
                    "Rescan mixed: protected {protect_ok}/{protect_fail} fail, verified {v_ok}/{v_fail} fail"
                ),
                false,
            );
        }
        self.persist_config();
    }

    fn protect_path_ui(&mut self, path: PathBuf, is_folder: bool) {
        match self.secrets_vault.protect_file(&path) {
            Ok(r) => {
                let p = path.display().to_string();
                if is_folder && !self.protected_folders.contains(&p) {
                    self.protected_folders.push(p);
                    self.persist_config();
                }
                self.protection_status = ProtectionStatus::Secure;
                self.user_manual_override = true;
                self.files_protected = self.secrets_vault.files.len();
                self.last_protection_scan =
                    chrono::Local::now().format("%H:%M:%S").to_string();
                self.flash(
                    format!(
                        "Protected {} proof(s) → {}",
                        r.proof_count,
                        r.sidecar.display()
                    ),
                    true,
                );
            }
            Err(e) => {
                self.protection_status = ProtectionStatus::ThreatDetected;
                self.flash(format!("Protect failed: {e}"), false);
                self.threat_log.push(e);
            }
        }
    }

    fn verify_path_ui(&mut self, path: PathBuf) {
        match self.secrets_vault.verify_file(&path) {
            Ok(v) => {
                self.protection_status = ProtectionStatus::Secure;
                self.user_manual_override = true;
                self.last_protection_scan =
                    chrono::Local::now().format("%H:%M:%S").to_string();
                self.flash(v.message, true);
            }
            Err(e) => {
                self.protection_status = ProtectionStatus::ThreatDetected;
                self.flash(format!("Verify failed: {e}"), false);
                self.threat_log.push(e);
            }
        }
    }

    /// On every launch: keypair, default vault folder, protect it, re-verify inventory.
    fn bootstrap_protection(&mut self) {
        self.recent_activity
            .push_front("Initializing MKPE vault…".into());

        match self.secrets_vault.bootstrap() {
            Ok(workspace) => {
                let ws = workspace.display().to_string();
                if !self.protected_folders.iter().any(|p| p == &ws) {
                    self.protected_folders.insert(0, ws.clone());
                }
                // Protect any other configured workspaces that exist but lack a sidecar.
                let extra: Vec<String> = self
                    .protected_folders
                    .iter()
                    .filter(|p| p.as_str() != ws.as_str())
                    .cloned()
                    .collect();
                for folder in extra {
                    let path = PathBuf::from(&folder);
                    if path.is_dir() {
                        let sidecar = morse_kirby_core::default_sidecar_path(&path);
                        if !sidecar.is_file() {
                            match self.secrets_vault.protect_file(&path) {
                                Ok(_) => self
                                    .recent_activity
                                    .push_front(format!("Protected workspace: {folder}")),
                                Err(e) => self
                                    .recent_activity
                                    .push_front(format!("Workspace protect failed ({folder}): {e}")),
                            }
                        } else if let Err(e) = self.secrets_vault.verify_file(&path) {
                            self.recent_activity
                                .push_front(format!("Workspace verify failed ({folder}): {e}"));
                        }
                    }
                }

                self.files_protected = self.secrets_vault.files.len();
                self.last_protection_scan =
                    chrono::Local::now().format("%H:%M:%S").to_string();
                self.protection_status = ProtectionStatus::Secure;
                self.user_manual_override = true;
                // service_running comes from health.json (LAW-14), not vault bootstrap.
                self.recent_activity.push_front(format!(
                    "Vault active: {ws} ({} entries)",
                    self.files_protected
                ));
                if let Some(s) = &self.secrets_vault.last_status {
                    self.recent_activity.push_front(s.clone());
                }
                self.persist_config();
            }
            Err(e) => {
                self.protection_status = ProtectionStatus::Offline;
                self.recent_activity
                    .push_front(format!("Vault init failed: {e}"));
                self.threat_log.push(e);
            }
        }
    }

    fn load_config(&mut self) {
        if let Ok(content) = std::fs::read_to_string(&self.config_path) {
            if let Ok(config) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(paths) = config["service_config"]["watch_paths"].as_array() {
                    self.protected_folders = paths
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect();
                }
            }
        }
    }
    
    /// DESK-IO-01: config write failures MUST surface (flash + threat_log).
    fn persist_config(&mut self) {
        match self.save_config() {
            Ok(restart_note) => {
                if let Some(note) = restart_note {
                    self.flash(note, false);
                }
            }
            Err(e) => {
                self.flash(format!("Config save failed: {e}"), false);
                self.threat_log.push(e);
            }
        }
    }

    /// Write service-aligned config. Returns Ok(Some(warning)) if the file
    /// saved but service restart could not be confirmed.
    fn save_config(&self) -> Result<Option<String>, String> {
        if let Some(parent) = self.config_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("config dir create {}: {e}", parent.display())
            })?;
        }

        let mut config = if let Ok(content) = std::fs::read_to_string(&self.config_path) {
            serde_json::from_str::<serde_json::Value>(&content).unwrap_or(serde_json::json!({}))
        } else {
            serde_json::json!({})
        };

        if !config["service_config"].is_object() {
            config["service_config"] = serde_json::json!({});
        }

        config["service_config"]["watch_paths"] = serde_json::json!(self.protected_folders);
        config["service_config"]["interval_seconds"] = serde_json::json!(900);
        config["service_config"]["key_path"] =
            serde_json::json!(engine::keypair_path().display().to_string());
        config["service_config"]["auto_create_missing_proofs"] = serde_json::json!(true);
        config["logging"] = serde_json::json!({
            "log_dir": engine::mkpe_data_dir().join("logs").display().to_string()
        });

        let updated = serde_json::to_string_pretty(&config)
            .map_err(|e| format!("config serialize: {e}"))?;
        std::fs::write(&self.config_path, updated).map_err(|e| {
            format!("config write {}: {e}", self.config_path.display())
        })?;

        match self.restart_service() {
            Ok(()) => Ok(None),
            Err(e) => Ok(Some(format!("Config saved; service restart: {e}"))),
        }
    }

    /// Attempt to bounce mkpe_service. Missing binary is a named warning, not silence.
    fn restart_service(&self) -> Result<(), String> {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/IM", "mkpe_service.exe"])
            .output();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let local = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("mkpe_service.exe")));
        if let Some(path) = local {
            if path.is_file() {
                std::process::Command::new(&path)
                    .spawn()
                    .map_err(|e| format!("spawn {}: {e}", path.display()))?;
                return Ok(());
            }
        }
        match std::process::Command::new("mkpe_service.exe").spawn() {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("mkpe_service.exe not started: {e}")),
        }
    }
    
    fn refresh_logs(&mut self) {
        // LAW-14: service liveness from health.json (not log-file guesswork).
        let max_age = 2 * 900; // 2× default scan interval
        self.service_running = morse_kirby_core::read_best_health()
            .map(|h| h.is_alive(max_age))
            .unwrap_or(false);
        if let Some(h) = morse_kirby_core::read_best_health() {
            if let Some(scan) = h.last_scan_utc {
                self.last_protection_scan = scan.format("%H:%M:%S").to_string();
            }
            if h.files_checked > 0 {
                self.files_protected = h.files_checked as usize;
            }
            if !self.user_manual_override {
                self.protection_status = if h.errors == 0 && self.service_running {
                    ProtectionStatus::Secure
                } else if h.errors > 0 {
                    ProtectionStatus::ThreatDetected
                } else if !self.service_running {
                    ProtectionStatus::Offline
                } else {
                    ProtectionStatus::Secure
                };
            }
        }

        let log_dir = PathBuf::from("C:\\ProgramData\\MKPE\\logs");
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        // Prefer service audit log; fall back to legacy name.
        let log_file = {
            let audit = log_dir.join(format!("audit_{today}.jsonl"));
            if audit.exists() {
                audit
            } else {
                log_dir.join(format!("{today}.jsonl"))
            }
        };

        self.recent_activity.clear();
        self.threat_log.clear();

        if log_file.exists() {
            if let Ok(content) = std::fs::read_to_string(&log_file) {
                for line in content.lines() {
                    if let Ok(entry) = serde_json::from_str::<LogEntry>(line) {
                        let time = entry.timestamp_utc.split('T').nth(1).unwrap_or("").split('.').next().unwrap_or("");
                        
                        match entry.action.as_str() {
                            "scan_completed" => {
                                self.last_protection_scan = time.to_string();
                                if let Some(num_str) = entry.details.split("Checked: ").nth(1) {
                                    if let Some(num) = num_str.split(',').next() {
                                        self.files_protected = num.trim().parse().unwrap_or(0);
                                    }
                                }
                                // Only update status if user hasn't manually overridden it
                                if !self.user_manual_override {
                                    if entry.details.contains("Errors: 0") {
                                        self.protection_status = ProtectionStatus::Secure;
                                    } else {
                                        self.protection_status = ProtectionStatus::ThreatDetected;
                                    }
                                }
                            },
                            "scan_started" => {
                                if !self.user_manual_override {
                                    self.protection_status = ProtectionStatus::Scanning;
                                }
                                let msg = format!("Protection scan initiated at {time}");
                                self.recent_activity.push_front(msg);
                            },
                            "verify" if entry.status == "ERROR" => {
                                let error_msg = format!("Verification error: {}", entry.details);
                                self.threat_log.push(error_msg.clone());
                                self.recent_activity.push_front(error_msg);
                            },
                            _ => {
                                let msg = format!("{} - {}", entry.action, entry.details);
                                self.recent_activity.push_front(msg);
                            }
                        }
                    }
                }
            }
        }
        
        if self.recent_activity.len() > 50 {
            self.recent_activity.truncate(50);
        }
    }
    
    fn show_vault(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add_space(20.0);
            ui.vertical(|ui| {
                ui.add_space(10.0);
                ui.label(egui::RichText::new("Secrets Vault").size(20.0));
                ui.label(egui::RichText::new("Track file creation and trust levels").size(12.0).color(egui::Color32::GRAY));
                
                ui.add_space(20.0);
                
                // BIG CRISP MKPE LOGO with NEON RING - RIGHT HERE!
                let (glow_color, status_text) = match self.protection_status {
                    ProtectionStatus::Secure => (egui::Color32::from_rgb(0, 200, 255), "PROTECTED"),  // Neon blue
                    ProtectionStatus::Scanning => (egui::Color32::from_rgb(255, 200, 100), "SCANNING"),
                    ProtectionStatus::ThreatDetected => (egui::Color32::from_rgb(255, 50, 50), "OFFLINE"),  // Red
                    ProtectionStatus::Offline => (egui::Color32::from_rgb(255, 50, 50), "OFFLINE"),  // Neon red
                };
                
                ui.horizontal(|ui| {
                    ui.vertical_centered(|ui| {
                        // BIG MKPE LOGO with NEON RING
                        let (rect, _) = ui.allocate_exact_size(egui::vec2(120.0, 120.0), egui::Sense::hover());
                        let painter = ui.painter();
                        let center = rect.center();
                        
                        // BIG neon glow effect
                        for i in (0..6).rev() {
                            let glow_radius = 50.0 + (i as f32 * 8.0);
                            let alpha = 50 - (i * 6);
                            let mut color_with_alpha = glow_color;
                            color_with_alpha[3] = alpha as u8;
                            painter.circle_filled(center, glow_radius, color_with_alpha);
                        }
                        
                        // BIG main circle
                        painter.circle_filled(center, 45.0, glow_color);
                        
                        // BIG MKPE TEXT LOGO (simplified to avoid API issues)
                        painter.text(
                            center,
                            egui::Align2::CENTER_CENTER,
                            "MKPE v2.0",
                            egui::FontId::proportional(20.0),
                            egui::Color32::from_rgb(10, 10, 15),
                        );
                        
                        ui.add_space(10.0);
                        ui.label(egui::RichText::new(status_text).size(14.0).color(glow_color).strong());
                    });
                    
                    ui.add_space(30.0);
                    
                    // Files Protected stats next to logo
                    ui.vertical_centered(|ui| {
                        ui.label(egui::RichText::new("Files Protected").size(16.0).strong());
                        ui.add_space(5.0);
                        ui.label(egui::RichText::new(self.files_protected.to_string()).size(48.0).color(egui::Color32::from_rgb(100, 200, 255)));
                        ui.label(egui::RichText::new("Active Monitoring").size(12.0).color(egui::Color32::GRAY));
                    });
                });
                
                ui.add_space(20.0);
                // Vault tab owns protect/verify actions (core-backed).
                self.secrets_vault.show_vault_ui(ui);
                self.files_protected = self.secrets_vault.files.len();
            });
        });
    }
}

impl eframe::App for MkpeApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Smooth status-ring animation
        ctx.request_repaint_after(std::time::Duration::from_millis(33));
        // Drop flash after 4s
        if let Some((_, _, t)) = &self.action_flash {
            if t.elapsed().as_secs() >= 4 {
                self.action_flash = None;
            }
        }
        // Auto-refresh logs every 3 seconds
        if self.last_refresh.elapsed().as_secs() >= 3 {
            self.refresh_logs();
            self.last_refresh = std::time::Instant::now();
        }
        
        // Sleek dark theme + accent buttons
        let mut style = (*ctx.style()).clone();
        style.visuals = egui::Visuals::dark();
        style.visuals.window_rounding = egui::Rounding::same(8.0);
        style.visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(14, 16, 22);
        style.visuals.extreme_bg_color = egui::Color32::from_rgb(8, 10, 14);
        style.visuals.faint_bg_color = egui::Color32::from_rgb(22, 26, 34);
        style.visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(28, 36, 48);
        style.visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(0, 120, 160);
        style.visuals.widgets.active.bg_fill = egui::Color32::from_rgb(0, 180, 220);
        style.visuals.selection.bg_fill = egui::Color32::from_rgb(0, 90, 130);
        ctx.set_style(style);
        
        // Main layout
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                // Sleek icon sidebar
                egui::SidePanel::left("icon_sidebar")
                    .exact_width(60.0)
                    .resizable(false)
                    .show_inside(ui, |ui| {
                        ui.add_space(20.0);
                        
                        // Clean MKPE logo with NEON GLOW - NO THREAT ICONS
                        let (glow_color, status_text) = match self.protection_status {
                            ProtectionStatus::Secure => (egui::Color32::from_rgb(0, 200, 255), "PROTECTED"),  // Neon blue
                            ProtectionStatus::Scanning => (egui::Color32::from_rgb(255, 200, 100), "SCANNING"),
                            ProtectionStatus::ThreatDetected => (egui::Color32::from_rgb(255, 50, 50), "OFFLINE"),  // Red but no threat icon
                            ProtectionStatus::Offline => (egui::Color32::from_rgb(255, 50, 50), "OFFLINE"),  // Neon red
                        };
                        
                        ui.vertical_centered(|ui| {
                            // Load and display YOUR actual MKPE icon with neon glow
                            let (rect, _) = ui.allocate_exact_size(egui::vec2(50.0, 50.0), egui::Sense::hover());
                            let painter = ui.painter();
                            let center = rect.center();
                            
                            // Neon glow effect behind YOUR icon
                            for i in (0..4).rev() {
                                let glow_radius = 20.0 + (i as f32 * 4.0);
                                let alpha = 40 - (i * 8);
                                let mut color_with_alpha = glow_color;
                                color_with_alpha[3] = alpha as u8;
                                painter.circle_filled(center, glow_radius, color_with_alpha);
                            }
                            
                            // MKPE TEXT LOGO (simplified to avoid API issues)
                            painter.text(
                                center,
                                egui::Align2::CENTER_CENTER,
                                "MKPE",
                                egui::FontId::proportional(12.0),
                                egui::Color32::from_rgb(10, 10, 15),
                            );
                            
                            ui.label(egui::RichText::new(status_text).size(8.0).color(glow_color));
                        });
                        
                        ui.add_space(30.0);
                        
                        // Navigation icons
                        let tab_icon = |ui: &mut egui::Ui, tab: Tab, icon: &str, current: &Tab| {
                            let is_selected = tab == *current;
                            let color = if is_selected {
                                egui::Color32::from_rgb(100, 200, 255)
                            } else {
                                egui::Color32::from_gray(100)
                            };
                            
                            let button = egui::Button::new(egui::RichText::new(icon).size(20.0).color(color))
                                .fill(if is_selected { egui::Color32::from_rgb(30, 30, 40) } else { egui::Color32::TRANSPARENT })
                                .min_size(egui::vec2(40.0, 40.0));
                            
                            ui.add(button).clicked()
                        };
                        
                        if tab_icon(ui, Tab::Protection, "🏠", &self.selected_tab) {
                            self.selected_tab = Tab::Protection;
                        }
                        ui.add_space(10.0);
                        
                        if tab_icon(ui, Tab::Folders, "📁", &self.selected_tab) {
                            self.selected_tab = Tab::Folders;
                        }
                        ui.add_space(10.0);
                        
                        if tab_icon(ui, Tab::Activity, "📊", &self.selected_tab) {
                            self.selected_tab = Tab::Activity;
                        }
                        
                        ui.add_space(10.0);
                        
                        if tab_icon(ui, Tab::Vault, "🔐", &self.selected_tab) {
                            self.selected_tab = Tab::Vault;
                        }
                    });
                
                // Main content area
                egui::CentralPanel::default().show_inside(ui, |ui| {
                    ui.add_space(20.0);
                    
                    match self.selected_tab {
                        Tab::Protection => self.show_protection_dashboard(ui),
                        Tab::Folders => self.show_folders(ui),
                        Tab::Activity => self.show_activity(ui),
                        Tab::Vault => self.show_vault(ui),
                    }
                });
            });
        });
    }
}

impl MkpeApp {
    fn show_protection_dashboard(&mut self, ui: &mut egui::Ui) {
        // Main protection status
        ui.horizontal(|ui| {
            ui.add_space(20.0);
            ui.vertical(|ui| {
                ui.add_space(10.0);
                
                // Clean status message — grounded in vault state
                let (status_msg, status_color, sub_msg) = match self.protection_status {
                    ProtectionStatus::Secure => (
                        "Your Work is Protected",
                        egui::Color32::from_rgb(80, 240, 200),
                        "Vault sealed · cryptographic proofs verified",
                    ),
                    ProtectionStatus::Scanning => (
                        "Sealing & Verifying…",
                        egui::Color32::from_rgb(255, 200, 100),
                        "Creating .mkpe sidecars and checking hashes",
                    ),
                    ProtectionStatus::ThreatDetected => (
                        "Verification Issue",
                        egui::Color32::from_rgb(255, 120, 120),
                        "A protected path failed verify — see Activity",
                    ),
                    ProtectionStatus::Offline => (
                        "Vault Not Ready",
                        egui::Color32::from_rgb(180, 180, 200),
                        "Bootstrap failed or no workspaces yet",
                    ),
                };
                
                ui.label(egui::RichText::new(status_msg).size(26.0).color(status_color).strong());
                ui.label(egui::RichText::new(sub_msg).size(13.0).color(egui::Color32::from_rgb(140, 150, 170)));
                
                ui.add_space(14.0);
                // Primary actions — each does real core work
                ui.horizontal(|ui| {
                    let btn = |ui: &mut egui::Ui, label: &str, tip: &str| {
                        ui.add(
                            egui::Button::new(egui::RichText::new(label).size(14.0).strong())
                                .min_size(egui::vec2(118.0, 36.0))
                                .rounding(egui::Rounding::same(8.0)),
                        )
                        .on_hover_text(tip)
                        .clicked()
                    };
                    if btn(
                        ui,
                        "Protect file",
                        "Sign file → writes sibling .mkpe (same as CLI mkpe sign)",
                    ) {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title("Protect file with MKPE")
                            .pick_file()
                        {
                            self.protect_path_ui(path, false);
                        }
                    }
                    if btn(
                        ui,
                        "Protect folder",
                        "Sign entire folder tree → folder/.mkpe sidecar",
                    ) {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title("Protect folder with MKPE")
                            .pick_folder()
                        {
                            self.protect_path_ui(path, true);
                        }
                    }
                    if btn(
                        ui,
                        "Verify file",
                        "Re-hash file and check against its .mkpe proof",
                    ) {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title("Verify protected file")
                            .pick_file()
                        {
                            self.verify_path_ui(path);
                        }
                    }
                    if btn(
                        ui,
                        "Verify folder",
                        "Verify folder contents against folder/.mkpe",
                    ) {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title("Verify protected folder")
                            .pick_folder()
                        {
                            self.verify_path_ui(path);
                        }
                    }
                    if btn(
                        ui,
                        "Rescan all",
                        "Re-seal every workspace and re-verify the vault inventory",
                    ) {
                        self.run_full_rescan();
                    }
                    if btn(
                        ui,
                        "Genesis scan",
                        "Scan folder/file → .mkpe proofs + GENESIS.mkpe.json birth certificate (creation day)",
                    ) {
                        // Prefer folder (workspace birth); file also supported via same dialog chain
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title("Genesis scan — choose folder to certify")
                            .pick_folder()
                        {
                            match self.secrets_vault.genesis_scan(&path) {
                                Ok(r) => {
                                    let p = path.display().to_string();
                                    if !self.protected_folders.contains(&p) {
                                        self.protected_folders.push(p);
                                        self.persist_config();
                                    }
                                    self.protection_status = ProtectionStatus::Secure;
                                    self.user_manual_override = true;
                                    self.files_protected = self.secrets_vault.files.len();
                                    self.last_protection_scan =
                                        chrono::Local::now().format("%H:%M:%S").to_string();
                                    self.flash(
                                        format!(
                                            "Genesis {} · {} files · born {} · cert {}",
                                            r.genesis_id,
                                            r.file_count,
                                            &r.created_at[..r.created_at.len().min(19)],
                                            r.genesis_path.display()
                                        ),
                                        true,
                                    );
                                }
                                Err(e) => {
                                    self.protection_status = ProtectionStatus::ThreatDetected;
                                    self.flash(format!("Genesis scan failed: {e}"), false);
                                }
                            }
                        }
                    }
                });
                if let Some((msg, ok, _)) = &self.action_flash {
                    let c = if *ok {
                        egui::Color32::from_rgb(80, 240, 200)
                    } else {
                        egui::Color32::from_rgb(255, 120, 140)
                    };
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new(msg).size(13.0).color(c).strong());
                } else if let Some(status) = &self.secrets_vault.last_status {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(status)
                            .size(12.0)
                            .color(egui::Color32::from_rgb(120, 200, 220)),
                    );
                }

                ui.add_space(16.0);
                
                // Animated status orb — click runs real rescan (not a fake toggle)
                let (glow_color, accent, status_text) = self.status_palette();
                let t = self.anim_t0.elapsed().as_secs_f32();
                let pulse = 0.55 + 0.45 * (t * 2.2).sin().abs();
                
                ui.vertical_centered(|ui| {
                    ui.add_space(8.0);
                    let (rect, response) =
                        ui.allocate_exact_size(egui::vec2(210.0, 210.0), egui::Sense::click());
                    let painter = ui.painter();
                    let center = rect.center();
                    
                    if response.clicked() {
                        self.run_full_rescan();
                    }
                    if response.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }

                    // Soft outer bloom
                    for i in (0..5).rev() {
                        let glow_radius = 72.0 + (i as f32 * 12.0) + pulse * 6.0;
                        let alpha = ((28.0 + pulse * 36.0) as u8).saturating_sub(i as u8 * 5);
                        let mut c = glow_color;
                        c[3] = alpha;
                        painter.circle_stroke(
                            center,
                            glow_radius,
                            egui::Stroke::new(3.0 + pulse * 2.0, c),
                        );
                    }
                    // Dual ring: cool core + accent highlight
                    painter.circle_stroke(
                        center,
                        78.0,
                        egui::Stroke::new(5.5, glow_color),
                    );
                    painter.circle_stroke(
                        center,
                        68.0 + pulse * 3.0,
                        egui::Stroke::new(2.0, accent),
                    );
                    // Inner disc
                    let mut disc = egui::Color32::from_rgb(12, 18, 28);
                    disc[3] = 220;
                    painter.circle_filled(center, 58.0, disc);
                    
                    painter.text(
                        center - egui::vec2(0.0, 8.0),
                        egui::Align2::CENTER_CENTER,
                        "MKPE",
                        egui::FontId::proportional(30.0),
                        egui::Color32::WHITE,
                    );
                    painter.text(
                        center + egui::vec2(0.0, 18.0),
                        egui::Align2::CENTER_CENTER,
                        status_text,
                        egui::FontId::proportional(11.0),
                        accent,
                    );
                    
                    ui.add_space(10.0);
                    ui.label(
                        egui::RichText::new("Click orb → re-seal workspaces & verify vault")
                            .size(12.0)
                            .color(egui::Color32::from_rgb(130, 145, 165)),
                    );
                });
                
                ui.add_space(30.0);
                
                // Files Protected stats below logo
                ui.horizontal_centered(|ui| {
                    ui.label(egui::RichText::new("Files Protected").size(16.0).strong());
                    ui.add_space(10.0);
                    ui.label(egui::RichText::new(self.files_protected.to_string()).size(32.0).color(egui::Color32::from_rgb(100, 200, 255)));
                    ui.add_space(10.0);
                    ui.label(egui::RichText::new("Active Monitoring").size(12.0).color(egui::Color32::GRAY));
                });
                
                ui.add_space(20.0);
                
                // Protection stats in beautiful cards
                ui.horizontal(|ui| {
                    // Files Protected
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(25, 35, 45))
                        .rounding(egui::Rounding::same(12.0))
                        .inner_margin(egui::Margin::same(20.0))
                        .show(ui, |ui| {
                            ui.set_min_width(180.0);
                            ui.vertical_centered(|ui| {
                                ui.label(egui::RichText::new("📁").size(24.0));
                                ui.label(egui::RichText::new("FILES PROTECTED").size(10.0).color(egui::Color32::GRAY));
                                ui.add_space(8.0);
                                ui.label(egui::RichText::new(self.files_protected.to_string()).size(32.0).color(egui::Color32::from_rgb(100, 255, 150)));
                            });
                        });
                    
                    ui.add_space(15.0);
                    
                    // Last Scan
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(25, 35, 45))
                        .rounding(egui::Rounding::same(12.0))
                        .inner_margin(egui::Margin::same(20.0))
                        .show(ui, |ui| {
                            ui.set_min_width(180.0);
                            ui.vertical_centered(|ui| {
                                ui.label(egui::RichText::new("🕐").size(24.0));
                                ui.label(egui::RichText::new("LAST SCAN").size(10.0).color(egui::Color32::GRAY));
                                ui.add_space(8.0);
                                ui.label(egui::RichText::new(&self.last_protection_scan).size(18.0).color(egui::Color32::WHITE));
                            });
                        });
                });
                
                ui.add_space(30.0);
                
                // Protected Folders Summary
                ui.label(egui::RichText::new("Protected Workspaces").size(16.0).color(egui::Color32::WHITE));
                ui.add_space(10.0);
                
                if self.protected_folders.is_empty() {
                    ui.colored_label(egui::Color32::YELLOW, "⚠️ No workspaces protected yet");
                    ui.add_space(5.0);
                    ui.label(egui::RichText::new("Add folders to protect your creative work").size(12.0).color(egui::Color32::GRAY));
                } else {
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(25, 25, 30))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::same(15.0))
                        .show(ui, |ui| {
                            for folder in &self.protected_folders {
                                let exists = PathBuf::from(folder).exists();
                                let (icon, color) = if exists {
                                    ("✅", egui::Color32::from_rgb(100, 255, 150))
                                } else {
                                    ("❌", egui::Color32::from_rgb(255, 100, 100))
                                };
                                
                                ui.horizontal(|ui| {
                                    ui.colored_label(color, icon);
                                    ui.label(egui::RichText::new(folder).size(12.0));
                                });
                                ui.add_space(5.0);
                            }
                        });
                }
            });
        });
    }
    
    fn show_folders(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add_space(20.0);
            ui.vertical(|ui| {
                ui.add_space(10.0);
                ui.label(egui::RichText::new("Protected Workspaces").size(20.0));
                ui.label(egui::RichText::new("Add folders to protect your creative work").size(12.0).color(egui::Color32::GRAY));
                
                ui.add_space(20.0);
                
                if ui.button(egui::RichText::new("➕ Add Workspace").size(14.0)).clicked() {
                    self.show_add_dialog = !self.show_add_dialog;
                }
                
                ui.add_space(15.0);
                
                // Add folder dialog
                if self.show_add_dialog {
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(30, 30, 40))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::same(15.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label("Workspace path:");
                                ui.text_edit_singleline(&mut self.new_folder_input);
                                
                                if ui.button("📂 Browse").clicked() {
                                    if let Some(path) = rfd::FileDialog::new().pick_folder() {
                                        self.new_folder_input = path.display().to_string();
                                    }
                                }
                                
                                if ui.button("Protect").clicked() && !self.new_folder_input.is_empty() {
                                    let folder = PathBuf::from(&self.new_folder_input);
                                    if folder.exists() {
                                        match self.secrets_vault.protect_file(&folder) {
                                            Ok(r) => {
                                                if !self
                                                    .protected_folders
                                                    .contains(&self.new_folder_input)
                                                {
                                                    self.protected_folders
                                                        .push(self.new_folder_input.clone());
                                                }
                                                self.files_protected =
                                                    self.secrets_vault.files.len();
                                                self.protection_status = ProtectionStatus::Secure;
                                                self.recent_activity.push_front(format!(
                                                    "Protected workspace {} → {}",
                                                    folder.display(),
                                                    r.sidecar.display()
                                                ));
                                                self.persist_config();
                                                self.new_folder_input.clear();
                                                self.show_add_dialog = false;
                                            }
                                            Err(e) => {
                                                self.recent_activity.push_front(format!(
                                                    "Protect workspace failed: {e}"
                                                ));
                                            }
                                        }
                                    }
                                }
                                
                                if ui.button("Cancel").clicked() {
                                    self.show_add_dialog = false;
                                    self.new_folder_input.clear();
                                }
                            });
                        });
                    
                    ui.add_space(15.0);
                }
                
                // List protected folders
                let mut to_remove = None;
                
                for (i, folder) in self.protected_folders.iter().enumerate() {
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(25, 25, 30))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::same(15.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let exists = PathBuf::from(folder).exists();
                                let (icon, color) = if exists {
                                    ("✅", egui::Color32::from_rgb(100, 255, 150))
                                } else {
                                    ("❌", egui::Color32::from_rgb(255, 100, 100))
                                };
                                
                                ui.colored_label(color, icon);
                                ui.label(egui::RichText::new(folder).size(14.0));
                                
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button(egui::RichText::new("Remove").color(egui::Color32::from_rgb(255, 100, 100))).clicked() {
                                        to_remove = Some(i);
                                    }
                                });
                            });
                        });
                    
                    ui.add_space(8.0);
                }
                
                if let Some(index) = to_remove {
                    self.protected_folders.remove(index);
                    self.persist_config();
                }
            });
        });
    }
    
    fn show_activity(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add_space(20.0);
            ui.vertical(|ui| {
                ui.add_space(10.0);
                ui.label(egui::RichText::new("Protection Activity").size(20.0));
                ui.label(egui::RichText::new("Recent security events and scans").size(12.0).color(egui::Color32::GRAY));
                
                ui.add_space(20.0);
                
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for activity in &self.recent_activity {
                        let is_threat = activity.contains("⚠️") || activity.contains("threat");
                        let color = if is_threat {
                            egui::Color32::from_rgb(255, 150, 150)
                        } else {
                            egui::Color32::LIGHT_GRAY
                        };
                        
                        ui.horizontal(|ui| {
                            ui.add_space(10.0);
                            ui.colored_label(color, activity);
                        });
                        ui.add_space(5.0);
                    }
                });
            });
        });
    }
}

fn main() -> Result<(), eframe::Error> {
    // Initialize crash handler
    crash_handler::initialize_crash_handler();
    
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 600.0])
            .with_min_inner_size([800.0, 500.0])
            .with_title("MKPE - Protection System"),
        ..Default::default()
    };
    
    eframe::run_native(
        "MKPE Protection System",
        options,
        Box::new(|_cc| Box::new(MkpeApp::default())),
    )
}