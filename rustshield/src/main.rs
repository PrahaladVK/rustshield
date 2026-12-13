mod acl;
mod api;
mod db;
mod full_scan;
mod paths;
mod process_scan;
mod protect;
mod quarantine;
mod scanner;
mod watcher;
mod yara_scanner;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread;

use api::{init_uptime, AppState};
use db::SignatureDb;
use full_scan::ScanProgress;
use yara_scanner::YaraEngine;

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    init_uptime();
    log::info!("RustShield v{} starting...", env!("CARGO_PKG_VERSION"));

    let data_dir = paths::data_dir();
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        log::error!("Cannot create data folder {}: {}", data_dir.display(), e);
        std::process::exit(1);
    }
    log::info!("Data folder: {}", data_dir.display());

    // Also covers files quarantined by versions before 1.2.0.
    let qdir = paths::quarantine_dir();
    if qdir.is_dir() {
        if let Err(e) = acl::harden_quarantine_dir(&qdir) {
            log::warn!("Could not lock down the quarantine folder: {}", e);
        }
    }

    let db = match SignatureDb::open(paths::db_path()) {
        Ok(db) => Arc::new(db),
        Err(e) => {
            log::error!(
                "Cannot open signature database {}: {}",
                paths::db_path().display(),
                e
            );
            std::process::exit(1);
        }
    };
    seed_test_signatures(&db);
    log::info!("Signature database ready");

    let user_rules = paths::user_rules_dir();
    let yara = match YaraEngine::load(Some(&user_rules)) {
        Ok(y) => y,
        Err(e) => {
            log::error!("Cannot load YARA rules: {}", e);
            std::process::exit(1);
        }
    };
    let progress = Arc::new(Mutex::new(ScanProgress::default()));
    let last_report = Arc::new(Mutex::new(None));
    let cancel = Arc::new(AtomicBool::new(false));
    let scanning = Arc::new(AtomicBool::new(false));

    watcher::load_protection_setting();
    if !watcher::protection_enabled() {
        log::warn!("Real-time protection is paused (turn it on in the app)");
    }
    let watcher_db = db.clone();
    let watcher_yara = yara.clone();
    thread::spawn(move || {
        let paths = watcher::resolve_watch_paths();
        if paths.is_empty() {
            log::warn!("No watchable paths found — real-time protection inactive");
        } else {
            log::info!("Real-time protection covering {} location(s)", paths.len());
            if let Err(e) = watcher::watch_paths(&paths, watcher_db, watcher_yara) {
                log::error!("Watcher failed: {:?}", e);
            }
        }
    });

    let state = AppState {
        db,
        yara,
        progress,
        last_report,
        cancel,
        scanning,
    };
    let app = api::build_router(state);
    let addr = "127.0.0.1:7878";
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            log::error!(
                "Cannot listen on {} ({}). Is another RustShield engine already running?",
                addr,
                e
            );
            std::process::exit(1);
        }
    };
    log::info!("API ready on http://{}", addr);
    if let Err(e) = axum::serve(listener, app).await {
        log::error!("API server stopped: {}", e);
        std::process::exit(1);
    }
}

fn seed_test_signatures(db: &SignatureDb) {
    let eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    let _ = db.add_signature(eicar, "EICAR-Test-File", 1);
}
