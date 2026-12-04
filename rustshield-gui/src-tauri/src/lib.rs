// The desktop app. The interface is the React frontend in ../src, which talks
// to the RustShield protection service (the engine) on 127.0.0.1:7878.
// This file starts that service in the background when the app opens, so
// users never have to start it themselves.

use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

const ENGINE_ADDR: &str = "127.0.0.1:7878";

fn engine_running() -> bool {
    let addr: SocketAddr = ENGINE_ADDR.parse().expect("valid address");
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

/// The engine ships next to the app's own executable.
fn engine_path() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let path = dir.join(if cfg!(windows) {
        "rustshield-engine.exe"
    } else {
        "rustshield-engine"
    });
    path.is_file().then_some(path)
}

fn spawn_engine() -> Result<(), String> {
    if engine_running() {
        return Ok(());
    }
    let path = engine_path().ok_or("The protection service is missing. Reinstall RustShield.")?;
    let mut cmd = std::process::Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("The protection service could not start ({e})."))
}

/// Called from the interface's "Start protection" button.
#[tauri::command]
fn start_engine() -> Result<(), String> {
    spawn_engine()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(e) = spawn_engine() {
        eprintln!("{e}");
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![start_engine])
        .run(tauri::generate_context!())
        .expect("error while running RustShield");
}
