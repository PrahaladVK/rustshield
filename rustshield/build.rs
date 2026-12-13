// Stores the bundled YARA rules inside the executable in encoded form.
//
// The rules contain the very strings they look for (ransomware commands,
// download cradles, the EICAR marker). Embedded as plain text, they would make
// RustShield's own executable match its rules, and other antivirus products
// would see malware-like text in it. Encoding them keeps the executable free
// of those strings; they are decoded in memory when the engine starts.

use std::{env, fs, path::Path};

const RULE_FILES: &[&str] = &["eicar.yar", "ransomware.yar", "suspicious_pe.yar"];
/// Must match `RULE_KEY` in src/yara_scanner.rs.
const KEY: &[u8] = b"RustShield-rules";

fn main() {
    let out = env::var("OUT_DIR").expect("OUT_DIR");
    for name in RULE_FILES {
        let src = Path::new("rules").join(name);
        println!("cargo:rerun-if-changed={}", src.display());
        let bytes = fs::read(&src).unwrap_or_else(|e| panic!("read {}: {e}", src.display()));
        let encoded: Vec<u8> = bytes
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ KEY[i % KEY.len()])
            .collect();
        fs::write(Path::new(&out).join(format!("{name}.bin")), encoded).expect("write rule");
    }
}
