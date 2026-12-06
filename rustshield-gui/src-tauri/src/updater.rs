// Updates RustShield from GitHub releases.
//
// When the app opens it checks the latest release in the background. If a
// newer version is out, it asks "Update now?" and, on yes, downloads the new
// installer, checks its signature against the public key in tauri.conf.json,
// and installs it. The installer closes the app, updates it and opens it
// again. Downloads with a missing or wrong signature are refused.
//
// This file only needs the app handle, so it also builds into older
// versions of the app (their download builds add it, so they can update too).

use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tauri_plugin_updater::UpdaterExt;

const TITLE: &str = "RustShield update";

/// Adds the plugins the updater needs. Call on the app builder.
pub fn plugins<R: Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder.plugin(tauri_plugin_updater::Builder::new().build())
}

/// Checks for an update in the background when the app starts. Says nothing
/// if there is no update or the PC is offline.
pub fn check_on_start<R: Runtime>(app: &AppHandle<R>) {
    // Development builds aren't installed, so there is nothing to update.
    if cfg!(debug_assertions) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || run_check(&app, false));
}

/// Called from the "Check for updates" button. Always tells the user the result.
#[tauri::command]
pub fn check_for_updates<R: Runtime>(app: AppHandle<R>) {
    std::thread::spawn(move || run_check(&app, true));
}

fn run_check<R: Runtime>(app: &AppHandle<R>, asked: bool) {
    let current = app.package_info().version.to_string();
    let found = tauri::async_runtime::block_on(async {
        app.updater()
            .map_err(|e| e.to_string())?
            .check()
            .await
            .map_err(|e| e.to_string())
    });
    let update = match found {
        Ok(Some(update)) => update,
        Ok(None) => {
            if asked {
                tell(
                    app,
                    MessageDialogKind::Info,
                    &format!("You have the latest version of RustShield ({current})."),
                );
            }
            return;
        }
        Err(e) => {
            log_error(&e);
            if asked {
                tell(
                    app,
                    MessageDialogKind::Warning,
                    "RustShield couldn't check for updates. Check your internet connection and try again.",
                );
            }
            return;
        }
    };

    let yes = app
        .dialog()
        .message(format!(
            "RustShield {} is available. You have {current}.\n\n\
             Update now? RustShield will close, update and open again. \
             Your quarantine, trusted files and history are kept.",
            update.version
        ))
        .title(TITLE)
        .kind(MessageDialogKind::Info)
        .buttons(MessageDialogButtons::OkCancelCustom(
            "Update now".into(),
            "Later".into(),
        ))
        .blocking_show();
    if !yes {
        return;
    }

    set_title(app, "RustShield - downloading the update...");
    let installed =
        tauri::async_runtime::block_on(update.download(|_, _| {}, || {})).and_then(|bytes| {
            // Windows can't replace the engine while it runs.
            stop_engine();
            update.install(bytes)
        });
    // On Windows the installer takes over and the app closes before this
    // point. Reaching it means something went wrong.
    if let Err(e) = installed {
        log_error(&e.to_string());
        set_title(app, "RustShield");
        tell(
            app,
            MessageDialogKind::Error,
            "The update couldn't be installed. Try again later, or download the latest \
             version from github.com/PrahaladVK/rustshield/releases.",
        );
    }
}

fn stop_engine() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/IM", "rustshield-engine.exe"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

fn tell<R: Runtime>(app: &AppHandle<R>, kind: MessageDialogKind, text: &str) {
    app.dialog()
        .message(text)
        .title(TITLE)
        .kind(kind)
        .buttons(MessageDialogButtons::Ok)
        .blocking_show();
}

fn set_title<R: Runtime>(app: &AppHandle<R>, title: &str) {
    if let Some(w) = app.webview_windows().values().next() {
        let _ = w.set_title(title);
    }
}

fn log_error(e: &str) {
    eprintln!("Update check failed: {e}");
}
