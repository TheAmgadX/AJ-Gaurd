use aj_gaurd_engine::TextSpan;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use tower_lsp_server::ls_types::{Position, Range, Uri};

/// Convert a UTF-8 byte offset inside `source` into an LSP UTF-16 `Position`.
pub fn byte_offset_to_position(source: &str, byte_offset: usize) -> Position {
    let clamped = byte_offset.min(source.len());
    // Ensure we never slice in the middle of a multi-byte UTF-8 character.
    let mut safe_offset = clamped;
    while safe_offset > 0 && !source.is_char_boundary(safe_offset) {
        safe_offset -= 1;
    }

    let prefix = &source[..safe_offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() as u32;
    let line_start = prefix.rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    let line_slice = &prefix[line_start..];
    let utf16_col: usize = line_slice.chars().map(char::len_utf16).sum();

    Position::new(line, utf16_col as u32)
}

/// Convert an `aj_gaurd_engine::TextSpan` to an LSP UTF-16 `Range`.
pub fn span_to_range(source: &str, span: &TextSpan) -> Range {
    Range::new(
        byte_offset_to_position(source, span.start_byte),
        byte_offset_to_position(source, span.end_byte),
    )
}

/// Convert an LSP UTF-16 `Position` back into a UTF-8 byte offset inside `source`.
pub fn position_to_byte_offset(source: &str, pos: Position) -> usize {
    let mut current_line = 0u32;
    let mut line_start = 0usize;

    for (idx, b) in source.bytes().enumerate() {
        if current_line == pos.line {
            break;
        }
        if b == b'\n' {
            current_line += 1;
            line_start = idx + 1;
        }
    }

    if current_line < pos.line {
        return source.len();
    }

    let rest = &source[line_start..];
    let line_end = rest.find('\n').unwrap_or(rest.len());
    let line_text = &rest[..line_end];

    let mut utf16_seen = 0u32;
    let mut byte_in_line = line_text.len();
    for (byte_idx, ch) in line_text.char_indices() {
        if utf16_seen >= pos.character {
            byte_in_line = byte_idx;
            break;
        }
        utf16_seen += ch.len_utf16() as u32;
    }

    line_start + byte_in_line
}

/// Convert a `file://` LSP `Uri` to a local filesystem `PathBuf`.
pub fn uri_to_path(uri: &Uri) -> Option<PathBuf> {
    let raw = uri.as_str();
    let stripped = raw.strip_prefix("file://")?;
    let decoded = percent_decode(stripped);
    Some(PathBuf::from(decoded))
}

/// Convert a local filesystem `Path` to a `file://` LSP `Uri`.
pub fn path_to_uri(path: &Path) -> Option<Uri> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let normalized = abs.to_string_lossy().replace('\\', "/");
    let encoded = percent_encode_path(&normalized);
    Uri::from_str(&format!("file://{encoded}")).ok()
}

fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' | b':' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}
