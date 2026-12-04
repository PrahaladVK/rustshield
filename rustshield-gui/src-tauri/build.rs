use std::path::Path;

fn main() {
    ensure_engine_binary();
    tauri_build::build()
}

/// The app bundles the protection service (`externalBin` in tauri.conf.json),
/// and Tauri needs `binaries/rustshield-engine-<target>.exe` to exist at build
/// time. Copy the engine's release build when there is one; otherwise leave an
/// empty placeholder so development builds still compile (the app then shows
/// "protection isn't running" until the engine is started by hand).
fn ensure_engine_binary() {
    let target = std::env::var("TARGET").unwrap_or_default();
    let ext = if target.contains("windows") {
        ".exe"
    } else {
        ""
    };
    let dest = format!("binaries/rustshield-engine-{target}{ext}");
    let src = format!("../../rustshield/target/release/rustshield{ext}");
    println!("cargo:rerun-if-changed={src}");
    println!("cargo:rerun-if-changed={dest}");
    std::fs::create_dir_all("binaries").expect("create binaries folder");
    if Path::new(&src).is_file() {
        let fresh = match (std::fs::metadata(&src), std::fs::metadata(&dest)) {
            (Ok(s), Ok(d)) => s.modified().ok() > d.modified().ok() || d.len() == 0,
            _ => true,
        };
        if fresh {
            std::fs::copy(&src, &dest).expect("copy engine binary");
        }
    } else if std::env::var_os("CI").is_some()
        && std::env::var("PROFILE").as_deref() == Ok("release")
    {
        panic!("Engine not built: run `cargo build --release` in rustshield/ before building the installer");
    } else if !Path::new(&dest).exists() {
        println!("cargo:warning=Engine not built; bundling an empty placeholder. Run `cargo build --release` in rustshield/ first for a working installer.");
        std::fs::write(&dest, b"").expect("write placeholder");
    }
}
