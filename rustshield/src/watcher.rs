// Real-time protection: watches the folders where downloads and dropped files
// usually land, and checks each file as it is created or changed.

use notify::{Event, EventKind, RecursiveMode, Watcher};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

use crate::db::SignatureDb;
use crate::paths;
use crate::protect;
use crate::yara_scanner::YaraEngine;

static PROTECTION_ON: AtomicBool = AtomicBool::new(true);

/// Whether new and changed files are checked as they appear.
pub fn protection_enabled() -> bool {
    PROTECTION_ON.load(Ordering::Relaxed)
}

/// Reads the saved setting; protection is on unless the user paused it.
pub fn load_protection_setting() {
    let paused = paths::protection_paused_marker().exists();
    PROTECTION_ON.store(!paused, Ordering::Relaxed);
}

/// Turns real-time protection on or off and remembers the choice.
pub fn set_protection(on: bool) -> std::io::Result<()> {
    let marker = paths::protection_paused_marker();
    if on {
        match std::fs::remove_file(&marker) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    } else {
        std::fs::write(&marker, b"paused by the user\n")?;
    }
    PROTECTION_ON.store(on, Ordering::Relaxed);
    log::info!(
        "Real-time protection {}",
        if on { "turned on" } else { "paused" }
    );
    Ok(())
}

/// The watched folders that exist on this PC.
pub fn resolve_watch_paths() -> Vec<String> {
    let profile = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Public".to_string());
    let temp = std::env::var("TEMP")
        .or_else(|_| std::env::var("TMP"))
        .unwrap_or_else(|_| format!(r"{profile}\AppData\Local\Temp"));
    let candidates = [
        format!(r"{profile}\Downloads"),
        format!(r"{profile}\Desktop"),
        format!(r"{profile}\Documents"),
        temp,
        format!(r"{profile}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
        r"C:\Users\Public\Downloads".to_string(),
        r"C:\ProgramData".to_string(),
    ];
    candidates
        .into_iter()
        .filter(|p| Path::new(p).exists())
        .collect()
}

/// Blocks, handling file events until the watcher stops.
pub fn watch_paths(
    paths: &[String],
    db: Arc<SignatureDb>,
    yara: Arc<YaraEngine>,
) -> notify::Result<()> {
    let (events_tx, events) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher = notify::recommended_watcher(events_tx)?;
    for path in paths {
        match watcher.watch(Path::new(path), RecursiveMode::Recursive) {
            Ok(()) => log::info!("Watching: {path}"),
            Err(e) => log::warn!("Could not watch {path}: {e:?}"),
        }
    }
    for event in events {
        match event {
            Ok(event) => handle_event(event, &db, &yara),
            Err(e) => log::warn!("Watch error: {e:?}"),
        }
    }
    Ok(())
}

fn handle_event(event: Event, db: &Arc<SignatureDb>, yara: &Arc<YaraEngine>) {
    let is_new_content = matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_));
    if !protection_enabled() || !is_new_content {
        return;
    }
    for path in event.paths {
        if path.is_file() && !paths::is_internal(&path) {
            protect::check_file(&path, db, yara);
        }
    }
}
