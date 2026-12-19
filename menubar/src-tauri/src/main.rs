// PawsOff menu bar app — Tauri backend.
//
// This creates a system tray icon (the paw) and shows/hides the panel
// when clicked, like Docker Desktop or GlobalProtect.
//
// The actual UI is served by PawsOff's Node.js menubar-server on port 4400.
// Tauri just wraps it as a native menu bar app with:
//   - System tray icon with tooltip
//   - Click to show/hide the panel positioned below the tray icon
//   - Auto-hide when the panel loses focus
//   - Launch PawsOff server on startup

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use tauri::{
    Manager,
    tray::{TrayIconBuilder, TrayIconEvent, MouseButton, MouseButtonState},
};

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            // Create the system tray icon
            let _tray = TrayIconBuilder::new()
                .tooltip("PawsOff — AI data protection")
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(window) = app.get_webview_window("main") {
                            if window.is_visible().unwrap_or(false) {
                                let _ = window.hide();
                            } else {
                                // Position the window near the tray icon
                                if let Ok(pos) = tray.rect() {
                                    let x = pos.position.x as f64 - 160.0; // center the 320px panel
                                    let y = pos.position.y as f64 + pos.size.height as f64;
                                    let _ = window.set_position(tauri::Position::Physical(
                                        tauri::PhysicalPosition::new(x as i32, y as i32),
                                    ));
                                }
                                let _ = window.show();
                                let _ = window.set_focus();
                            }
                        }
                    }
                })
                .build(app)?;

            // Hide window when it loses focus (like a real menu bar dropdown)
            let window = app.get_webview_window("main").unwrap();
            let w = window.clone();
            window.on_window_event(move |event| {
                if let tauri::WindowEvent::Focused(false) = event {
                    let _ = w.hide();
                }
            });

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error running PawsOff menu bar app");
}
