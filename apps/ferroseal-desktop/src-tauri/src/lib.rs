//! `ferroseal-desktop`: Cross-platform offline desktop GUI for FerroSeal (`.epkg`).

pub mod commands;
pub mod state;
pub mod types;

use state::AppState;

/// Run the FerroSeal desktop application.
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            commands::encrypt_file,
            commands::decrypt_file,
            commands::inspect_container,
            commands::verify_container,
            commands::rotate_container,
            commands::quorum_split,
            commands::quorum_reconstruct,
            commands::generate_keypair,
            commands::generate_pq_keypair,
            commands::cancel_job,
            commands::get_hardware_info,
            commands::select_file,
            commands::select_save_file,
            commands::get_file_info,
            commands::open_in_folder,
            commands::is_portable_mode,
            commands::open_url,
        ])
        .on_webview_event(|webview, event| {
            use tauri::{Emitter, Manager};
            if let tauri::WebviewEvent::DragDrop(drag_drop) = event {
                match drag_drop {
                    tauri::DragDropEvent::Drop { paths, .. } => {
                        let _ = webview.app_handle().emit("file-drop", paths);
                        let _ = webview.emit("file-drop", paths);
                    }
                    tauri::DragDropEvent::Enter { .. } => {
                        let _ = webview.app_handle().emit("file-drag-enter", ());
                        let _ = webview.emit("file-drag-enter", ());
                    }
                    tauri::DragDropEvent::Leave => {
                        let _ = webview.app_handle().emit("file-drag-leave", ());
                        let _ = webview.emit("file-drag-leave", ());
                    }
                    _ => {}
                }
            }
        })
        .on_window_event(|window, event| {
            use tauri::{Emitter, Manager};
            if let tauri::WindowEvent::DragDrop(drag_drop) = event {
                match drag_drop {
                    tauri::DragDropEvent::Drop { paths, .. } => {
                        let _ = window.app_handle().emit("file-drop", paths);
                        let _ = window.emit("file-drop", paths);
                    }
                    tauri::DragDropEvent::Enter { .. } => {
                        let _ = window.app_handle().emit("file-drag-enter", ());
                        let _ = window.emit("file-drag-enter", ());
                    }
                    tauri::DragDropEvent::Leave => {
                        let _ = window.app_handle().emit("file-drag-leave", ());
                        let _ = window.emit("file-drag-leave", ());
                    }
                    _ => {}
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running FerroSeal desktop application");
}
