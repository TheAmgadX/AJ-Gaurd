use std::path::Path;

/// One expected vulnerability assertion parsed from an inline `expect:` comment.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Expectation {
    pub file_path: String,
    pub line: usize,
    pub cwe_id: String,
}

/// Parse all `expect: CWE-XXX[, CWE-YYY]` inline assertions in a source string.
pub fn parse_expectations(file_path: &Path, source: &str) -> Vec<Expectation> {
    let path_str = file_path.to_string_lossy().to_string();
    let mut out = Vec::new();

    for (idx, line) in source.lines().enumerate() {
        let Some(pos) = line.find("expect:") else {
            continue;
        };
        let rest = &line[pos + "expect:".len()..];
        let trimmed_end = rest.split("*/").next().unwrap_or(rest);
        for tok in trimmed_end.split([',', ' ', '\t']) {
            let clean = tok.trim();
            if clean.to_ascii_uppercase().starts_with("CWE-") {
                out.push(Expectation {
                    file_path: path_str.clone(),
                    line: idx + 1,
                    cwe_id: clean.to_ascii_uppercase(),
                });
            }
        }
    }

    out
}
