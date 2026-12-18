use crate::position::{position_to_byte_offset, span_to_range};
use aj_gaurd_engine::{Finding, Language, Severity};
use std::collections::HashMap;
use std::fmt::Write;
use tower_lsp_server::ls_types::{
    CodeAction, CodeActionKind, CodeActionOrCommand, Diagnostic, DiagnosticSeverity, Hover,
    HoverContents, MarkupContent, MarkupKind, NumberOrString, Position, Range, TextEdit, Uri,
    WorkspaceEdit,
};

/// Map an `aj-gaurd-engine` `Finding` to an LSP `Diagnostic` for Zed squiggles & Project Panel badges.
pub fn finding_to_diagnostic(source: &str, finding: &Finding) -> Diagnostic {
    let range = span_to_range(source, &finding.span);
    let severity = match finding.severity {
        Severity::Critical | Severity::High => DiagnosticSeverity::ERROR,
        Severity::Medium => DiagnosticSeverity::WARNING,
        Severity::Low => DiagnosticSeverity::INFORMATION,
    };

    let mut message = format!(
        "[{}] {} ({} | {})\n{}",
        finding.severity,
        finding.title,
        finding.cwe_id,
        finding.owasp_2025,
        finding.message.trim()
    );
    if !finding.taint_trace.is_empty() {
        message.push_str("\n\nTaint Path:");
        for step in &finding.taint_trace {
            let _ = write!(
                message,
                "\n  -> {}:{} `{}` ({})",
                step.file_path, step.line, step.symbol, step.note
            );
        }
    }

    Diagnostic {
        range,
        severity: Some(severity),
        code: Some(NumberOrString::String(finding.rule_id.clone())),
        code_description: None,
        source: Some("aj-gaurd".to_string()),
        message,
        related_information: None,
        tags: None,
        data: None,
    }
}

/// Build a Markdown `Hover` card for findings covering `pos`.
pub fn findings_to_hover(source: &str, pos: Position, findings: &[Finding]) -> Option<Hover> {
    let offset = position_to_byte_offset(source, pos);
    let matching: Vec<&Finding> = findings
        .iter()
        .filter(|f| !f.suppressed && offset >= f.span.start_byte && offset <= f.span.end_byte)
        .collect();

    if matching.is_empty() {
        return None;
    }

    let mut md = String::new();
    for (idx, f) in matching.iter().enumerate() {
        if idx > 0 {
            md.push_str("\n---\n\n");
        }
        let _ = writeln!(
            md,
            "### [{}] {} (`{}` | {})\n",
            f.severity, f.title, f.rule_id, f.cwe_id
        );
        let _ = writeln!(md, "**OWASP 2025:** {}\n", f.owasp_2025);
        let _ = writeln!(md, "**Risk:** {}\n", f.message.trim());

        if !f.taint_trace.is_empty() {
            md.push_str("**Taint Path:**\n");
            for step in &f.taint_trace {
                let _ = writeln!(
                    md,
                    "- `{}:{}` `{}` — {}",
                    step.file_path, step.line, step.symbol, step.note
                );
            }
            md.push('\n');
        }

        let _ = writeln!(md, "**Suggested Remediation:**\n{}", f.remediation.trim());
    }

    let hover_range = span_to_range(source, &matching[0].span);
    Some(Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value: md,
        }),
        range: Some(hover_range),
    })
}

/// Build non-rewriting `CodeAction`s (`Suppress with aj-gaurd-ignore: CWE-XXX`).
pub fn findings_to_code_actions(
    uri: &Uri,
    source: &str,
    range: Range,
    findings: &[Finding],
) -> Vec<CodeActionOrCommand> {
    let lines: Vec<&str> = source.lines().collect();
    let mut actions = Vec::new();
    let mut seen_cwes = Vec::new();

    for f in findings {
        if f.suppressed {
            continue;
        }
        let f_range = span_to_range(source, &f.span);
        if !ranges_overlap(range, f_range) || seen_cwes.contains(&f.cwe_id) {
            continue;
        }
        seen_cwes.push(f.cwe_id.clone());

        let line_0 = f_range.start.line;
        let indent = lines
            .get(line_0 as usize)
            .map(|l| leading_whitespace(l))
            .unwrap_or("");
        let prefix = match f.language {
            Language::Python => "#",
            Language::JavaScript | Language::C | Language::Go => "//",
        };
        let comment_line = format!("{indent}{prefix} aj-gaurd-ignore: {}\n", f.cwe_id);
        let insert_pos = Position::new(line_0, 0);

        let mut changes = HashMap::new();
        changes.insert(
            uri.clone(),
            vec![TextEdit {
                range: Range::new(insert_pos, insert_pos),
                new_text: comment_line,
            }],
        );

        actions.push(CodeActionOrCommand::CodeAction(CodeAction {
            title: format!("Suppress with aj-gaurd-ignore: {}", f.cwe_id),
            kind: Some(CodeActionKind::QUICKFIX),
            diagnostics: None,
            edit: Some(WorkspaceEdit {
                changes: Some(changes),
                document_changes: None,
                change_annotations: None,
            }),
            command: None,
            is_preferred: Some(false),
            disabled: None,
            data: None,
        }));
    }

    actions
}

fn ranges_overlap(a: Range, b: Range) -> bool {
    !(a.end.line < b.start.line
        || (a.end.line == b.start.line && a.end.character < b.start.character)
        || b.end.line < a.start.line
        || (b.end.line == a.start.line && b.end.character < a.start.character))
}

fn leading_whitespace(line: &str) -> &str {
    let idx = line
        .find(|c: char| !c.is_whitespace())
        .unwrap_or(line.len());
    &line[..idx]
}
