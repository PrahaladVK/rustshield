// scanner.rs — detection pipeline with exception check as layer 0

use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use crate::db::SignatureDb;
use crate::yara_scanner::{YaraEngine, MALICIOUS_SEVERITY};

const ENTROPY_THRESHOLD: f64 = 7.4;
const HIGH_ENTROPY_SECTION_RATIO: f64 = 0.30;
const MIN_PE_BYTES: usize = 4_096;
const MAX_PE_BYTES: usize = 64 * 1024 * 1024;
const PE_EXTS: &[&str] = &["exe", "dll", "scr", "sys", "drv", "cpl", "ocx", "com"];
const TRUSTED_PREFIXES: &[&str] = &[
    "C:\\WINDOWS\\SYSTEM32\\",
    "C:\\WINDOWS\\SYSWOW64\\",
    "C:\\WINDOWS\\WINSXS\\",
    "C:\\PROGRAM FILES\\",
    "C:\\PROGRAM FILES (X86)\\",
    "C:\\PROGRAMDATA\\MICROSOFT\\",
    "C:\\WINDOWS\\SERVICING\\",
];
const PACKER_SECTION_NAMES: &[&str] = &[
    "UPX0",
    "UPX1",
    "UPX2",
    ".MPRESS1",
    ".MPRESS2",
    ".pack",
    ".perplex",
    "PEBundle",
    "PECompact",
    ".aspack",
    ".adata",
    "RLPack",
];

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Clean,
    Suspicious(String),
    Malicious(String),
}

pub struct ScanResult {
    pub path: String,
    pub sha256: String,
    pub verdict: Verdict,
}

struct PeSection {
    name: String,
    entropy: f64,
    is_executable: bool,
    is_writable: bool,
}

pub fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut c = [0u64; 256];
    for &b in data {
        c[b as usize] += 1;
    }
    let l = data.len() as f64;
    c.iter()
        .filter(|&&x| x > 0)
        .map(|&x| {
            let p = x as f64 / l;
            -p * p.log2()
        })
        .sum()
}

fn parse_pe_sections(data: &[u8]) -> Vec<PeSection> {
    let mut out = Vec::new();
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return out;
    }
    let pe_off = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap_or([0; 4])) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return out;
    }
    let num = u16::from_le_bytes([data[pe_off + 6], data[pe_off + 7]]) as usize;
    let opt = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
    if num > 96 {
        return out;
    }
    let sec = pe_off + 24 + opt;
    for i in 0..num {
        let s = sec + i * 40;
        if s + 40 > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[s..s + 8])
            .trim_matches('\0')
            .to_string();
        let raw_size =
            u32::from_le_bytes(data[s + 16..s + 20].try_into().unwrap_or([0; 4])) as usize;
        let raw_off =
            u32::from_le_bytes(data[s + 20..s + 24].try_into().unwrap_or([0; 4])) as usize;
        let chars = u32::from_le_bytes(data[s + 36..s + 40].try_into().unwrap_or([0; 4]));
        if raw_size == 0 || raw_off == 0 || raw_off >= data.len() {
            continue;
        }
        let end = (raw_off + raw_size).min(data.len());
        out.push(PeSection {
            name,
            entropy: shannon_entropy(&data[raw_off..end]),
            is_executable: (chars & 0x2000_0000) != 0,
            is_writable: (chars & 0x8000_0000) != 0,
        });
    }
    out
}

fn run_heuristics(sections: &[PeSection]) -> (u8, Vec<String>) {
    let mut score = 0u8;
    let mut reasons = Vec::new();
    if sections.is_empty() {
        return (0, reasons);
    }
    let cands: Vec<&PeSection> = sections
        .iter()
        .filter(|s| !s.name.eq_ignore_ascii_case(".rsrc") && !s.name.eq_ignore_ascii_case(".data"))
        .collect();
    let hi: Vec<&&PeSection> = cands
        .iter()
        .filter(|s| s.entropy >= ENTROPY_THRESHOLD)
        .collect();
    if !cands.is_empty() {
        let ratio = hi.len() as f64 / cands.len() as f64;
        if ratio >= HIGH_ENTROPY_SECTION_RATIO && !hi.is_empty() {
            reasons.push(format!(
                "High-entropy sections ({:.0}% > {:.1} bits): {}",
                ratio * 100.0,
                ENTROPY_THRESHOLD,
                hi.iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            score += 2;
        }
    }
    let wx: Vec<&PeSection> = sections
        .iter()
        .filter(|s| s.is_executable && s.is_writable)
        .collect();
    if !wx.is_empty() {
        reasons.push(format!(
            "Writable+executable sections: {}",
            wx.iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ));
        score += 2;
    }
    let pk: Vec<&str> = sections
        .iter()
        .filter_map(|s| {
            PACKER_SECTION_NAMES
                .iter()
                .find(|&&p| s.name.eq_ignore_ascii_case(p))
                .map(|_| s.name.as_str())
        })
        .collect();
    if !pk.is_empty() {
        reasons.push(format!("Known packer section names: {}", pk.join(",")));
        score += 1;
    }
    let non_empty = sections.iter().filter(|s| s.entropy > 0.5).count();
    if non_empty <= 1 && sections.len() <= 2 {
        reasons.push("Very few PE sections — possibly a packed stub".into());
        score += 1;
    }
    (score, reasons)
}

/// Windows' own folders and installed programs. Weak signals (heuristics and
/// review-level YARA matches) are ignored here; strong matches still count.
fn is_trusted_system_path(path: &Path) -> bool {
    let pu = path.to_string_lossy().replace('/', "\\").to_uppercase();
    TRUSTED_PREFIXES.iter().any(|p| pu.starts_with(*p))
}

fn heuristic_verdict(path: &Path) -> Verdict {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_default();
    if !PE_EXTS.contains(&ext.as_str()) {
        return Verdict::Clean;
    }
    if is_trusted_system_path(path) {
        return Verdict::Clean;
    }
    let size = path.metadata().map(|m| m.len()).unwrap_or(0) as usize;
    if !(MIN_PE_BYTES..=MAX_PE_BYTES).contains(&size) {
        return Verdict::Clean;
    }
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(_) => return Verdict::Clean,
    };
    let sections = parse_pe_sections(&data);
    if sections.is_empty() {
        return Verdict::Clean;
    }
    let (score, reasons) = run_heuristics(&sections);
    if score >= 2 {
        Verdict::Suspicious(reasons.join(" | "))
    } else {
        Verdict::Clean
    }
}

pub fn scan_file(
    path: &Path,
    db: &Arc<SignatureDb>,
    yara: &Arc<YaraEngine>,
) -> io::Result<ScanResult> {
    let path_str = path.to_string_lossy().to_string();

    // Layer 0: exception check by path (no hashing needed — fast)
    if db.is_path_excepted(&path_str).unwrap_or(false) {
        log::debug!("Excepted (path): {}", path_str);
        return Ok(ScanResult {
            path: path_str,
            sha256: String::new(),
            verdict: Verdict::Clean,
        });
    }

    let sha256 = hash_file(path)?;

    // Layer 0b: exception check by hash
    if db.is_hash_excepted(&sha256).unwrap_or(false) {
        log::debug!("Excepted (hash): {}", path_str);
        return Ok(ScanResult {
            path: path_str,
            sha256,
            verdict: Verdict::Clean,
        });
    }

    // Layer 1: hash signature DB
    if let Ok(Some((threat_name, _))) = db.lookup(&sha256) {
        return Ok(ScanResult {
            path: path_str,
            sha256,
            verdict: Verdict::Malicious(threat_name),
        });
    }

    // Layer 2: YARA
    // YARA rule sources contain the very strings they look for; skip pattern
    // matching for them (they are still hash-checked above and cannot run).
    let is_rule_source = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"))
        .unwrap_or(false);
    let hits = if is_rule_source {
        Vec::new()
    } else {
        yara.scan_file(path)
    };
    if !hits.is_empty() {
        let names = hits
            .iter()
            .map(|h| h.rule.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let max = hits.iter().map(|h| h.severity).max().unwrap_or(0);
        let verdict = if max >= MALICIOUS_SEVERITY {
            Verdict::Malicious(format!("YARA:{}", names))
        } else if is_trusted_system_path(path) {
            log::debug!("Review-level match ignored in system folder: {}", path_str);
            Verdict::Clean
        } else {
            Verdict::Suspicious(format!("YARA:{}", names))
        };
        return Ok(ScanResult {
            path: path_str,
            sha256,
            verdict,
        });
    }

    // Layer 3: PE heuristics
    Ok(ScanResult {
        path: path_str,
        sha256,
        verdict: heuristic_verdict(path),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_folders_are_trusted() {
        assert!(is_trusted_system_path(Path::new(
            r"C:\Windows\System32\apphelp.dll"
        )));
        assert!(is_trusted_system_path(Path::new(
            "c:/windows/syswow64/x.dll"
        )));
        assert!(is_trusted_system_path(Path::new(
            r"C:\Program Files\App\app.exe"
        )));
        assert!(!is_trusted_system_path(Path::new(
            r"C:\Users\a\Downloads\x.exe"
        )));
        assert!(!is_trusted_system_path(Path::new(
            r"C:\Windows\System32Fake\x.exe"
        )));
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[7u8; 1000]), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn non_pe_data_has_no_sections() {
        assert!(parse_pe_sections(b"just text").is_empty());
        let mut fake = vec![0u8; 128];
        fake[0] = b'M';
        fake[1] = b'Z';
        fake[0x3C] = 0xFF; // PE offset beyond end of buffer
        assert!(parse_pe_sections(&fake).is_empty());
    }

    #[test]
    fn heuristics_flag_packed_writable_code() {
        let sections = vec![
            PeSection {
                name: "UPX0".into(),
                entropy: 7.9,
                is_executable: true,
                is_writable: true,
            },
            PeSection {
                name: "UPX1".into(),
                entropy: 7.8,
                is_executable: true,
                is_writable: true,
            },
        ];
        let (score, reasons) = run_heuristics(&sections);
        assert!(score >= 5, "score was {score}");
        assert_eq!(reasons.len(), 3);
    }

    #[test]
    fn heuristics_ignore_normal_sections() {
        let sections = vec![
            PeSection {
                name: ".text".into(),
                entropy: 6.2,
                is_executable: true,
                is_writable: false,
            },
            PeSection {
                name: ".rdata".into(),
                entropy: 4.8,
                is_executable: false,
                is_writable: false,
            },
            PeSection {
                name: ".data".into(),
                entropy: 2.1,
                is_executable: false,
                is_writable: true,
            },
        ];
        assert_eq!(run_heuristics(&sections).0, 0);
    }

    // Uses harmless marker bytes and a test rule rather than EICAR, because
    // Windows Defender blocks EICAR files from being written to disk.
    #[test]
    fn pipeline_layers_and_exceptions() {
        let dir = std::env::temp_dir().join(format!("rs_scan_test_{}", std::process::id()));
        let rules = dir.join("rules");
        fs::create_dir_all(&rules).unwrap();
        fs::write(rules.join("test.yar"), r#"
            rule Test_Marker_High { meta: severity = 9 strings: $a = "RUSTSHIELD-TEST-MARKER-HIGH" condition: $a }
            rule Test_Marker_Low  { meta: severity = 3 strings: $a = "RUSTSHIELD-TEST-MARKER-LOW"  condition: $a }
        "#).unwrap();

        let high = dir.join("high.bin");
        let low = dir.join("low.bin");
        let by_hash = dir.join("known.bin");
        let clean = dir.join("notes.txt");
        fs::write(&high, b"xx RUSTSHIELD-TEST-MARKER-HIGH xx").unwrap();
        fs::write(&low, b"xx RUSTSHIELD-TEST-MARKER-LOW xx").unwrap();
        fs::write(&by_hash, b"bytes whose hash is in the signature DB").unwrap();
        fs::write(&clean, b"shopping list").unwrap();

        let db = Arc::new(SignatureDb::open_in_memory().unwrap());
        let yara = YaraEngine::load(Some(&rules)).unwrap();
        db.add_signature(&hash_file(&by_hash).unwrap(), "Test.HashMatch", 5)
            .unwrap();

        // Layer 1: hash signature
        let r = scan_file(&by_hash, &db, &yara).unwrap();
        assert_eq!(r.verdict, Verdict::Malicious("Test.HashMatch".into()));
        // Layer 2: YARA severity decides malicious vs suspicious
        assert!(matches!(
            scan_file(&high, &db, &yara).unwrap().verdict,
            Verdict::Malicious(_)
        ));
        assert!(matches!(
            scan_file(&low, &db, &yara).unwrap().verdict,
            Verdict::Suspicious(_)
        ));
        assert_eq!(
            scan_file(&clean, &db, &yara).unwrap().verdict,
            Verdict::Clean
        );
        // Rule sources must not match themselves
        assert_eq!(
            scan_file(&rules.join("test.yar"), &db, &yara)
                .unwrap()
                .verdict,
            Verdict::Clean
        );

        // Layer 0: exceptions by hash and by path win over detections
        db.add_exception(Some(&r.sha256), None, "known.bin", None)
            .unwrap();
        assert_eq!(
            scan_file(&by_hash, &db, &yara).unwrap().verdict,
            Verdict::Clean
        );
        db.add_exception(None, Some(&high.to_string_lossy()), "high.bin", None)
            .unwrap();
        assert_eq!(
            scan_file(&high, &db, &yara).unwrap().verdict,
            Verdict::Clean
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
