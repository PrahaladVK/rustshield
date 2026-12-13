// YARA-X pattern scanning. YARA rules describe malware *families* (byte
// patterns, string combinations, PE header traits), so a slightly modified
// variant of a known threat is still caught when its hash is new.
//
// The rules in `rules/` are compiled into the binary, so the release
// executable works from any folder. Extra `.yar` / `.yara` files can be
// dropped into `%ProgramData%\RustShield\rules` and are loaded at start-up.
//
// Each rule's `severity` meta (1-10) decides the verdict: 7 or higher is
// treated as malicious and quarantined, lower values are reported as
// suspicious only.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use yara_x::{Compiler, MetaValue, Rules, Scanner};

/// Files larger than this are not pattern-scanned (they are still hashed).
pub const MAX_YARA_BYTES: u64 = 64 * 1024 * 1024;

/// Severity used when a rule has no `severity` meta.
const DEFAULT_SEVERITY: i64 = 7;
pub const MALICIOUS_SEVERITY: i64 = 7;

/// The bundled rules, encoded by build.rs so the executable never contains
/// the strings they search for (it would otherwise detect itself).
const BUNDLED_RULES: &[(&str, &[u8])] = &[
    (
        "eicar.yar",
        include_bytes!(concat!(env!("OUT_DIR"), "/eicar.yar.bin")),
    ),
    (
        "ransomware.yar",
        include_bytes!(concat!(env!("OUT_DIR"), "/ransomware.yar.bin")),
    ),
    (
        "suspicious_pe.yar",
        include_bytes!(concat!(env!("OUT_DIR"), "/suspicious_pe.yar.bin")),
    ),
];
/// Must match `KEY` in build.rs.
const RULE_KEY: &[u8] = b"RustShield-rules";

fn decode_rule(encoded: &[u8]) -> String {
    let bytes: Vec<u8> = encoded
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ RULE_KEY[i % RULE_KEY.len()])
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// `.yar` and `.yara` files, in any letter case.
pub fn is_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"))
}

#[derive(Debug, Clone, PartialEq)]
pub struct YaraHit {
    pub rule: String,
    pub severity: i64,
}

pub struct YaraEngine {
    // Scanner creation borrows &Rules; a Mutex keeps sharing simple and safe.
    rules: Mutex<Rules>,
    rule_files: usize,
}

impl YaraEngine {
    /// Compile the bundled rules plus any rule files found in `extra_dir`.
    pub fn load(extra_dir: Option<&Path>) -> anyhow::Result<Arc<Self>> {
        let mut compiler = Compiler::new();
        let mut loaded = 0usize;

        for (name, encoded) in BUNDLED_RULES {
            let src = decode_rule(encoded);
            match compiler.add_source(src.as_str()) {
                Ok(_) => loaded += 1,
                Err(e) => log::warn!("YARA compile error in bundled {}: {}", name, e),
            }
        }

        if let Some(dir) = extra_dir.filter(|d| d.is_dir()) {
            for entry in fs::read_dir(dir)? {
                let path = entry?.path();
                if !is_rule_file(&path) {
                    continue;
                }
                match fs::read_to_string(&path) {
                    Ok(src) => match compiler.add_source(src.as_str()) {
                        Ok(_) => {
                            loaded += 1;
                            log::info!("Loaded user YARA rules: {}", path.display());
                        }
                        Err(e) => log::warn!("YARA compile error in {}: {}", path.display(), e),
                    },
                    Err(e) => log::warn!("Could not read {}: {}", path.display(), e),
                }
            }
        }

        log::info!("YARA engine ready: {} rule file(s) loaded", loaded);
        Ok(Arc::new(Self {
            rules: Mutex::new(compiler.build()),
            rule_files: loaded,
        }))
    }

    pub fn rule_files(&self) -> usize {
        self.rule_files
    }

    /// Scan raw bytes. Returns every matching rule with its severity.
    pub fn scan_bytes(&self, data: &[u8]) -> Vec<YaraHit> {
        let rules = self.rules.lock().unwrap_or_else(|e| e.into_inner());
        let mut scanner = Scanner::new(&rules);
        match scanner.scan(data) {
            Ok(results) => results
                .matching_rules()
                .map(|r| {
                    let severity = r
                        .metadata()
                        .find_map(|(k, v)| match (k, v) {
                            ("severity", MetaValue::Integer(i)) => Some(i),
                            _ => None,
                        })
                        .unwrap_or(DEFAULT_SEVERITY);
                    YaraHit {
                        rule: r.identifier().to_string(),
                        severity,
                    }
                })
                .collect(),
            Err(e) => {
                log::debug!("YARA scan error: {}", e);
                vec![]
            }
        }
    }

    /// Read the file then scan it. Files above `MAX_YARA_BYTES` are skipped.
    pub fn scan_file(&self, path: &Path) -> Vec<YaraHit> {
        if !path.metadata().is_ok_and(|m| m.len() <= MAX_YARA_BYTES) {
            return Vec::new();
        }
        fs::read(path)
            .map(|data| self.scan_bytes(&data))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_rules_are_not_stored_as_plain_text() {
        for (name, encoded) in BUNDLED_RULES {
            let raw = String::from_utf8_lossy(encoded);
            assert!(!raw.contains("rule "), "{name} is stored in plain text");
            assert!(
                decode_rule(encoded).contains("rule "),
                "{name} does not decode"
            );
        }
    }

    #[test]
    fn bundled_rules_compile_and_detect_eicar() {
        let engine = YaraEngine::load(None).unwrap();
        assert_eq!(engine.rule_files(), BUNDLED_RULES.len());
        // Assembled from pieces so this source file doesn't contain the test
        // string itself (it would otherwise be flagged when scanned).
        let eicar = concat!(
            r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
            "EICAR-STANDARD-",
            "ANTIVIRUS-TEST-FILE!$H+H*"
        )
        .as_bytes();
        let hits = engine.scan_bytes(eicar);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "EICAR_Test_File");
        assert_eq!(hits[0].severity, 10);
    }

    #[test]
    fn text_that_only_mentions_the_test_file_is_not_flagged() {
        let engine = YaraEngine::load(None).unwrap();
        let mention = format!(
            "// docs: the {}{} string",
            "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE"
        );
        assert!(engine.scan_bytes(mention.as_bytes()).is_empty());
    }

    #[test]
    fn rule_files_are_recognised_by_extension() {
        assert!(is_rule_file(Path::new("rules/test.yar")));
        assert!(is_rule_file(Path::new("CUSTOM.YARA")));
        assert!(!is_rule_file(Path::new("notes.txt")));
        assert!(!is_rule_file(Path::new("yar")));
    }

    #[test]
    fn clean_bytes_have_no_hits() {
        let engine = YaraEngine::load(None).unwrap();
        assert!(engine.scan_bytes(b"hello world").is_empty());
    }
}
