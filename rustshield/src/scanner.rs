// The detection pipeline. Each file goes through the layers in order and the
// first one with an answer decides the verdict:
//   0. exceptions the user added (by path, then by hash)
//   1. SHA-256 signature database
//   2. YARA-X rules
//   3. PE structure heuristics (executables only)

use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use crate::db::SignatureDb;
use crate::yara_scanner::{is_rule_file, YaraEngine, MALICIOUS_SEVERITY};

const ENTROPY_THRESHOLD: f64 = 7.4;
const HIGH_ENTROPY_SECTION_RATIO: f64 = 0.30;
/// Heuristic score at which an executable is reported as suspicious.
const SUSPICIOUS_SCORE: u8 = 2;
const MIN_PE_BYTES: usize = 4_096;
const MAX_PE_BYTES: usize = 64 * 1024 * 1024;
/// PE files declare their section count in 16 bits; real ones have a handful.
const MAX_PE_SECTIONS: usize = 96;
const PE_SECTION_HEADER_LEN: usize = 40;
const SECTION_EXECUTABLE: u32 = 0x2000_0000;
const SECTION_WRITABLE: u32 = 0x8000_0000;

const PE_EXTENSIONS: &[&str] = &["exe", "dll", "scr", "sys", "drv", "cpl", "ocx", "com"];
/// Windows' own folders and installed programs, upper-case.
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

impl Verdict {
    /// The value stored in the scan log and sent to the app.
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Clean => "clean",
            Verdict::Suspicious(_) => "suspicious",
            Verdict::Malicious(_) => "malicious",
        }
    }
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
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Bits of information per byte, from 0 (all the same) to 8 (random).
fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn read_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// The section table of a PE file. Returns nothing for non-PE or damaged data.
fn parse_pe_sections(data: &[u8]) -> Vec<PeSection> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return Vec::new();
    }
    let Some(pe_offset) = read_u32(data, 0x3C).map(|o| o as usize) else {
        return Vec::new();
    };
    if data.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0") {
        return Vec::new();
    }
    let (Some(section_count), Some(optional_header_len)) = (
        read_u16(data, pe_offset + 6),
        read_u16(data, pe_offset + 20),
    ) else {
        return Vec::new();
    };
    let section_count = section_count as usize;
    if section_count > MAX_PE_SECTIONS {
        return Vec::new();
    }

    let table = pe_offset + 24 + optional_header_len as usize;
    (0..section_count)
        .map(|i| table + i * PE_SECTION_HEADER_LEN)
        .take_while(|&header| header + PE_SECTION_HEADER_LEN <= data.len())
        .filter_map(|header| read_section(data, header))
        .collect()
}

fn read_section(data: &[u8], header: usize) -> Option<PeSection> {
    let name = String::from_utf8_lossy(&data[header..header + 8])
        .trim_matches('\0')
        .to_string();
    let raw_size = read_u32(data, header + 16)? as usize;
    let raw_offset = read_u32(data, header + 20)? as usize;
    let flags = read_u32(data, header + 36)?;
    if raw_size == 0 || raw_offset == 0 || raw_offset >= data.len() {
        return None;
    }
    let end = (raw_offset + raw_size).min(data.len());
    Some(PeSection {
        name,
        entropy: shannon_entropy(&data[raw_offset..end]),
        is_executable: flags & SECTION_EXECUTABLE != 0,
        is_writable: flags & SECTION_WRITABLE != 0,
    })
}

fn section_names(sections: &[&PeSection]) -> String {
    sections
        .iter()
        .map(|s| s.name.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// Packed or encrypted code looks random. Resources and data are skipped
/// because compressed images and the like are normal there.
fn check_entropy(sections: &[PeSection]) -> Option<(u8, String)> {
    let code: Vec<&PeSection> = sections
        .iter()
        .filter(|s| !s.name.eq_ignore_ascii_case(".rsrc") && !s.name.eq_ignore_ascii_case(".data"))
        .collect();
    let random: Vec<&PeSection> = code
        .iter()
        .copied()
        .filter(|s| s.entropy >= ENTROPY_THRESHOLD)
        .collect();
    if random.is_empty() {
        return None;
    }
    let ratio = random.len() as f64 / code.len() as f64;
    (ratio >= HIGH_ENTROPY_SECTION_RATIO).then(|| {
        let reason = format!(
            "High-entropy sections ({:.0}% > {:.1} bits): {}",
            ratio * 100.0,
            ENTROPY_THRESHOLD,
            section_names(&random)
        );
        (2, reason)
    })
}

/// Code that can rewrite itself is typical of unpackers and shellcode.
fn check_writable_code(sections: &[PeSection]) -> Option<(u8, String)> {
    let writable_code: Vec<&PeSection> = sections
        .iter()
        .filter(|s| s.is_executable && s.is_writable)
        .collect();
    (!writable_code.is_empty()).then(|| {
        let reason = format!(
            "Writable+executable sections: {}",
            section_names(&writable_code)
        );
        (2, reason)
    })
}

fn check_packer_names(sections: &[PeSection]) -> Option<(u8, String)> {
    let packed: Vec<&PeSection> = sections
        .iter()
        .filter(|s| {
            PACKER_SECTION_NAMES
                .iter()
                .any(|name| s.name.eq_ignore_ascii_case(name))
        })
        .collect();
    (!packed.is_empty()).then(|| {
        let reason = format!("Known packer section names: {}", section_names(&packed));
        (1, reason)
    })
}

fn check_tiny_stub(sections: &[PeSection]) -> Option<(u8, String)> {
    let with_content = sections.iter().filter(|s| s.entropy > 0.5).count();
    (with_content <= 1 && sections.len() <= 2).then(|| {
        (
            1,
            "Very few PE sections — possibly a packed stub".to_string(),
        )
    })
}

/// Adds up the checks that fired, with a reason for each.
fn run_heuristics(sections: &[PeSection]) -> (u8, Vec<String>) {
    if sections.is_empty() {
        return (0, Vec::new());
    }
    let checks = [
        check_entropy(sections),
        check_writable_code(sections),
        check_packer_names(sections),
        check_tiny_stub(sections),
    ];
    checks
        .into_iter()
        .flatten()
        .fold((0, Vec::new()), |(score, mut reasons), (points, reason)| {
            reasons.push(reason);
            (score + points, reasons)
        })
}

/// Weak signals (heuristics and review-level YARA matches) are ignored in
/// these folders; strong matches still count.
fn is_trusted_system_path(path: &Path) -> bool {
    let upper = path.to_string_lossy().replace('/', "\\").to_uppercase();
    TRUSTED_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

fn has_pe_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| PE_EXTENSIONS.iter().any(|pe| ext.eq_ignore_ascii_case(pe)))
}

fn heuristic_verdict(path: &Path) -> Verdict {
    if !has_pe_extension(path) || is_trusted_system_path(path) {
        return Verdict::Clean;
    }
    let size = path.metadata().map(|m| m.len()).unwrap_or(0) as usize;
    if !(MIN_PE_BYTES..=MAX_PE_BYTES).contains(&size) {
        return Verdict::Clean;
    }
    let Ok(data) = fs::read(path) else {
        return Verdict::Clean;
    };
    let (score, reasons) = run_heuristics(&parse_pe_sections(&data));
    if score >= SUSPICIOUS_SCORE {
        Verdict::Suspicious(reasons.join(" | "))
    } else {
        Verdict::Clean
    }
}

fn yara_verdict(path: &Path, yara: &YaraEngine) -> Option<Verdict> {
    // Rule sources contain the very strings they look for. They are still
    // hash-checked, and as text files they can't run.
    if is_rule_file(path) {
        return None;
    }
    let hits = yara.scan_file(path);
    let highest = hits.iter().map(|h| h.severity).max()?;
    let names = hits
        .iter()
        .map(|h| h.rule.as_str())
        .collect::<Vec<_>>()
        .join(",");
    Some(if highest >= MALICIOUS_SEVERITY {
        Verdict::Malicious(format!("YARA:{names}"))
    } else if is_trusted_system_path(path) {
        log::debug!(
            "Review-level match ignored in system folder: {}",
            path.display()
        );
        Verdict::Clean
    } else {
        Verdict::Suspicious(format!("YARA:{names}"))
    })
}

pub fn scan_file(
    path: &Path,
    db: &Arc<SignatureDb>,
    yara: &Arc<YaraEngine>,
) -> io::Result<ScanResult> {
    let path_str = path.to_string_lossy().to_string();
    let result = |sha256: String, verdict: Verdict| ScanResult {
        path: path_str.clone(),
        sha256,
        verdict,
    };

    // Checked before hashing, which is the slow part.
    if db.is_path_excepted(&path_str).unwrap_or(false) {
        log::debug!("Excepted (path): {path_str}");
        return Ok(result(String::new(), Verdict::Clean));
    }

    let sha256 = hash_file(path)?;
    if db.is_hash_excepted(&sha256).unwrap_or(false) {
        log::debug!("Excepted (hash): {path_str}");
        return Ok(result(sha256, Verdict::Clean));
    }

    if let Ok(Some((threat_name, _))) = db.lookup(&sha256) {
        return Ok(result(sha256, Verdict::Malicious(threat_name)));
    }

    let verdict = yara_verdict(path, yara).unwrap_or_else(|| heuristic_verdict(path));
    Ok(result(sha256, verdict))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(name: &str, entropy: f64, is_executable: bool, is_writable: bool) -> PeSection {
        PeSection {
            name: name.into(),
            entropy,
            is_executable,
            is_writable,
        }
    }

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
    fn pe_extensions_ignore_case() {
        assert!(has_pe_extension(Path::new("setup.EXE")));
        assert!(has_pe_extension(Path::new("lib.dll")));
        assert!(!has_pe_extension(Path::new("notes.txt")));
        assert!(!has_pe_extension(Path::new("no_extension")));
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
            section("UPX0", 7.9, true, true),
            section("UPX1", 7.8, true, true),
        ];
        let (score, reasons) = run_heuristics(&sections);
        assert!(score >= 5, "score was {score}");
        assert_eq!(reasons.len(), 3);
    }

    #[test]
    fn heuristics_ignore_normal_sections() {
        let sections = vec![
            section(".text", 6.2, true, false),
            section(".rdata", 4.8, false, false),
            section(".data", 2.1, false, true),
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
        let verdict = |path: &Path| scan_file(path, &db, &yara).unwrap().verdict;

        // Layer 1: hash signature
        assert_eq!(
            verdict(&by_hash),
            Verdict::Malicious("Test.HashMatch".into())
        );
        // Layer 2: YARA severity decides malicious vs suspicious
        assert!(matches!(verdict(&high), Verdict::Malicious(_)));
        assert!(matches!(verdict(&low), Verdict::Suspicious(_)));
        assert_eq!(verdict(&clean), Verdict::Clean);
        // Rule sources must not match themselves
        assert_eq!(verdict(&rules.join("test.yar")), Verdict::Clean);

        // Layer 0: exceptions by hash and by path win over detections
        let known_hash = hash_file(&by_hash).unwrap();
        db.add_exception(Some(&known_hash), None, "known.bin", None)
            .unwrap();
        assert_eq!(verdict(&by_hash), Verdict::Clean);
        db.add_exception(None, Some(&high.to_string_lossy()), "high.bin", None)
            .unwrap();
        assert_eq!(verdict(&high), Verdict::Clean);

        let _ = fs::remove_dir_all(&dir);
    }
}
