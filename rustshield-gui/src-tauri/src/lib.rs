// The desktop app. The interface is the React frontend in ../src, which talks
// to the RustShield protection service (the engine) on 127.0.0.1:7878.
// This file starts that service in the background when the app opens, so
// users never have to start it themselves.

mod updater;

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

/// Writes a scan report to the place the user picked in the Save dialog.
/// Only plain-text (.txt) files can be written.
#[tauri::command]
fn save_text_file(path: String, contents: String) -> Result<(), String> {
    let p = std::path::Path::new(&path);
    let is_txt = p
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("txt"));
    if !is_txt {
        return Err("Reports can only be saved as .txt files.".into());
    }
    std::fs::write(p, contents).map_err(|e| format!("The report couldn't be saved ({e})."))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(e) = spawn_engine() {
        eprintln!("{e}");
    }
    updater::plugins(tauri::Builder::default())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            updater::check_on_start(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            start_engine,
            save_text_file,
            updater::check_for_updates
        ])
        .run(tauri::generate_context!())
        .expect("error while running RustShield");
}

#[cfg(test)]
mod tests {
    use super::save_text_file;

    #[test]
    fn saves_text_reports_and_refuses_other_files() {
        let dir = std::env::temp_dir().join(format!("rs_report_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let ok = dir.join("RustShield quick scan report.TXT");
        save_text_file(ok.to_string_lossy().into(), "report body".into()).unwrap();
        assert_eq!(std::fs::read_to_string(&ok).unwrap(), "report body");

        for bad in ["report.exe", "report", "report.txt.bat"] {
            let p = dir.join(bad);
            assert!(save_text_file(p.to_string_lossy().into(), "x".into()).is_err());
            assert!(!p.exists(), "{bad} must not be written");
        }

        let missing = dir.join("no-such-folder").join("r.txt");
        assert!(save_text_file(missing.to_string_lossy().into(), "x".into()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
