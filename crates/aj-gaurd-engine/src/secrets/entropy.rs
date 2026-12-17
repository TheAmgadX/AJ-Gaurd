use std::collections::HashMap;

/// Strip string delimiters (and optional Python string prefixes like `r` or `b`).
pub fn unquote_literal(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_prefix = if let Some(rest) = trimmed.strip_prefix(['r', 'R', 'b', 'B', 'u', 'U']) {
        if rest.starts_with(['"', '\'']) {
            rest
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    for delim in ["\"\"\"", "'''", "\"", "'", "`"] {
        if let Some(inner) = without_prefix
            .strip_prefix(delim)
            .and_then(|s| s.strip_suffix(delim))
        {
            return inner;
        }
    }
    without_prefix
}

/// Compute Shannon entropy (bits per character) for a candidate secret string.
pub fn shannon_entropy(value: &str) -> f64 {
    let len = value.chars().count();
    if len == 0 {
        return 0.0;
    }

    let mut counts: HashMap<char, usize> = HashMap::new();
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }

    let len_f = len as f64;
    counts.values().fold(0.0, |acc, &count| {
        let p = (count as f64) / len_f;
        acc - p * p.log2()
    })
}

/// Filter common non-secret strings (URLs, paths, sentences, placeholder markers).
pub fn is_likely_placeholder(value: &str) -> bool {
    if value.chars().any(char::is_whitespace) {
        return true;
    }

    let lower = value.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.starts_with('/')
        || lower.starts_with("./")
        || lower.starts_with("../")
    {
        return true;
    }

    const MARKERS: &[&str] = &[
        "changeme",
        "replace_me",
        "your_api_key",
        "your-secret",
        "example.com",
        "<your",
        "placeholder",
        "xxxxxxxx",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}
