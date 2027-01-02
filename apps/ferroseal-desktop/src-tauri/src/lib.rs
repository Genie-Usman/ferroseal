//! `ferroseal-desktop`: Cross-platform offline desktop GUI for FerroSeal (`.epkg`).

pub mod commands;
pub mod state;
pub mod types;

use state::AppState;

/// Run the FerroSeal desktop application.
pub fn run() {
    tauri::Builder::default()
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
        ])
        .on_webview_event(|webview, event| {
            use tauri::Emitter;
            if let tauri::WebviewEvent::DragDrop(drag_drop) = event {
                match drag_drop {
                    tauri::DragDropEvent::Drop { paths, .. } => {
                        let _ = webview.emit("file-drop", paths);
                    }
                    tauri::DragDropEvent::Enter { .. } => {
                        let _ = webview.emit("file-drag-enter", ());
                    }
                    tauri::DragDropEvent::Leave => {
                        let _ = webview.emit("file-drag-leave", ());
                    }
                    _ => {}
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running FerroSeal desktop application");
}
