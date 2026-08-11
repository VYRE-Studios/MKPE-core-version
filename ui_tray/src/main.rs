//! MKPE System Tray Application
//! Lightweight tray icon with menu and status window

#![windows_subsystem = "windows"] // No console window

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tray_icon::{
    menu::{Menu, MenuItem, PredefinedMenuItem, MenuEvent},
    TrayIconBuilder, Icon,
};
use winit::event_loop::{ControlFlow, EventLoopBuilder};

struct AppState {
    service_running: bool,
    last_scan_time: String,
    files_checked: i32,
    errors: i32,
}

fn load_icon_from_file() -> Option<Icon> {
    let icon_paths = vec![
        "C:\\Kalyx\\MKPE\\v1.0.0\\assets\\icons\\mkpe_tray.ico",
        "C:\\MKPE\\assets\\icons\\mkpe_tray.ico",
        "C:\\mkpe\\assets\\icons\\mkpe_tray.ico",
        ".\\assets\\icons\\mkpe_tray.ico",
        "mkpe_tray.ico",
    ];
    
    for path in icon_paths {
        if std::path::Path::new(path).exists() {
            if let Ok(image) = image::open(path) {
                let rgba = image.to_rgba8();
                let (width, height) = rgba.dimensions();
                if let Ok(icon) = Icon::from_rgba(rgba.into_raw(), width, height) {
                    return Some(icon);
                }
            }
        }
    }
    
    // Fallback: create a simple icon programmatically
    None
}

fn create_default_icon() -> Icon {
    // Create cyan 32x32 icon
    let size: u32 = 32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    
    for y in 0..size {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            // Draw a simple cyan square with border
            if x < 2 || x >= size - 2 || y < 2 || y >= size - 2 {
                // White border
                rgba[idx] = 255;
                rgba[idx + 1] = 255;
                rgba[idx + 2] = 255;
                rgba[idx + 3] = 255;
            } else {
                // Cyan fill
                rgba[idx] = 0;
                rgba[idx + 1] = 255;
                rgba[idx + 2] = 255;
                rgba[idx + 3] = 255;
            }
        }
    }
    
    Icon::from_rgba(rgba, size, size).expect("Failed to create icon")
}

/// LAW-14 / TRAY-HEALTH-01: liveness from `health.json`, not log-file guesswork.
fn check_service_status() -> AppState {
    const MAX_AGE_SECS: i64 = 2 * 900; // 2× default service interval
    match morse_kirby_core::read_best_health() {
        Some(h) if h.is_alive(MAX_AGE_SECS) => {
            let last_scan_time = h
                .last_scan_utc
                .map(|t| t.format("%H:%M:%S").to_string())
                .unwrap_or_else(|| "Never".into());
            AppState {
                service_running: true,
                last_scan_time,
                files_checked: h.files_checked as i32,
                errors: h.errors as i32,
            }
        }
        Some(_) | None => AppState {
            service_running: false,
            last_scan_time: "Never".to_string(),
            files_checked: 0,
            errors: 0,
        },
    }
}

fn show_status_message(state: &AppState) {
    let status = if state.service_running {
        format!(
            "MKPE Service: Running\nLast Scan: {}\nFiles: {} | Errors: {}",
            state.last_scan_time, state.files_checked, state.errors
        )
    } else {
        "MKPE Service: Not Running".to_string()
    };
    
    // Simple message box
    #[cfg(windows)]
    unsafe {
        use windows::core::PCSTR;
        use windows::Win32::UI::WindowsAndMessaging::{MessageBoxA, MB_OK, MB_ICONINFORMATION};
        MessageBoxA(
            None,
            PCSTR(format!("{}\0", status).as_ptr()),
            PCSTR(b"MKPE Status\0".as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let event_loop = EventLoopBuilder::new().build()?;
    
    // Load icon
    let icon = load_icon_from_file().unwrap_or_else(|| create_default_icon());
    
    // Create menu
    let tray_menu = Menu::new();
    let show_status = MenuItem::new("Show Status", true, None);
    let separator = PredefinedMenuItem::separator();
    let quit = MenuItem::new("Quit MKPE", true, None);
    
    tray_menu.append(&show_status)?;
    tray_menu.append(&separator)?;
    tray_menu.append(&quit)?;
    
    // Build tray icon
    let tray_icon = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip("MKPE - Provenance Engine")
        .with_icon(icon)
        .build()?;
    
    let state = Arc::new(Mutex::new(check_service_status()));
    
    // Update status periodically
    let state_update = state.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(5));
            let new_state = check_service_status();
            if let Ok(mut s) = state_update.lock() {
                *s = new_state;
            }
        }
    });
    
    // Handle menu clicks
    let show_status_id = show_status.id().clone();
    let quit_id = quit.id().clone();
    let state_clone = state.clone();
    
    let menu_channel = MenuEvent::receiver();
    
    // Run event loop
    event_loop.run(move |_event, elwt| {
        elwt.set_control_flow(ControlFlow::WaitUntil(
            std::time::Instant::now() + Duration::from_millis(100)
        ));
        
        // Check for menu events
        if let Ok(event) = menu_channel.try_recv() {
            if event.id == show_status_id {
                let current_state = state_clone.lock().unwrap();
                show_status_message(&current_state);
            } else if event.id == quit_id {
                elwt.exit();
            }
        }
    })?;
    
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use morse_kirby_core::{write_health, SystemHealth};
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// TRAY-HEALTH-01: fresh health.json ⇒ service_running true.
    #[test]
    fn tray_health_01_reads_alive_health_json() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("MKPE_DATA_DIR", dir.path());
        let path = dir.path().join("health.json");
        let h = SystemHealth::running("MKPEIntegrityService").with_scan(7, 1);
        write_health(&path, &h).unwrap();
        let state = check_service_status();
        std::env::remove_var("MKPE_DATA_DIR");
        assert!(state.service_running);
        assert_eq!(state.files_checked, 7);
        assert_eq!(state.errors, 1);
    }

    /// TRAY-HEALTH-01 intended fail: stopped health ⇒ not running.
    #[test]
    fn tray_health_01_missing_health_is_not_running() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("MKPE_DATA_DIR", dir.path());
        let path = dir.path().join("health.json");
        write_health(&path, &SystemHealth::stopped("MKPEIntegrityService")).unwrap();
        let state = check_service_status();
        std::env::remove_var("MKPE_DATA_DIR");
        assert!(
            !state.service_running,
            "stopped health must show Not Running"
        );
    }
}

