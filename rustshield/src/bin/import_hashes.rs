// A separate small binary: `cargo run --bin import_hashes -- hashes.csv`
// Reads a CSV of (sha256,threat_name) pairs and loads them into the
// signature database. Point this at a CSV exported from a public feed
// like MalwareBazaar (https://bazaar.abuse.ch/export/) — they publish
// hash lists specifically so tools like this can consume them without
// anyone needing to touch live malware samples.

use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};

#[path = "../db.rs"]
#[allow(dead_code)]
mod db;
#[path = "../paths.rs"]
#[allow(dead_code)]
mod paths;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: import_hashes <path-to-csv>");
        eprintln!("CSV format: sha256,threat_name  (lines starting with # are ignored)");
        std::process::exit(1);
    }

    let db_path = paths::db_path();
    if let Some(dir) = db_path.parent() {
        if let Err(e) = std::fs::create_dir_all(dir) {
            eprintln!("Cannot create {}: {}", dir.display(), e);
            std::process::exit(1);
        }
    }
    let database = match db::SignatureDb::open(&db_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Cannot open signature DB {}: {}", db_path.display(), e);
            std::process::exit(1);
        }
    };

    let file = match File::open(&args[1]) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Cannot open {}: {}", args[1], e);
            std::process::exit(1);
        }
    };

    let (mut count, mut skipped) = (0usize, 0usize);
    for line in BufReader::new(file).lines() {
        let Ok(line) = line else {
            skipped += 1;
            continue;
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, ',');
        let sha256 = parts.next().unwrap_or("").trim().trim_matches('"');
        let threat_name = parts.next().unwrap_or("").trim().trim_matches('"');
        if !is_sha256(sha256) || threat_name.is_empty() {
            skipped += 1;
            continue;
        }
        match database.add_signature(sha256, threat_name, 5) {
            Ok(_) => count += 1,
            Err(_) => skipped += 1,
        }
    }

    println!(
        "Imported {} signatures into {} ({} lines skipped).",
        count,
        db_path.display(),
        skipped
    );
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
