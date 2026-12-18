import type { Finding, ScanReport, Severity } from '../types/scan';

const SEVERITY_COLORS: Record<Severity, [number, number, number]> = {
  Critical: [159, 29, 53],
  High: [185, 58, 72],
  Medium: [109, 40, 217],
  Low: [71, 85, 105],
};

function sanitizePdfText(raw: string): string {
  return raw.replace(/[^\x20-\x7E\n]/g, ' ');
}

/** Generate and download a structured client-side PDF audit report from `ScanReport`. */
export async function exportAuditReportPdf(report: ScanReport, findings: Finding[]): Promise<void> {
  const { jsPDF } = await import('jspdf');
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 44;
  const contentWidth = pageWidth - margin * 2;
  let y = 0;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 48) {
      doc.addPage();
      y = 48;
    }
  };

  // Header Banner (Dark Plum / Burgundy Executive Strip)
  doc.setFillColor(18, 14, 26);
  doc.rect(0, 0, pageWidth, 104, 'F');
  doc.setFillColor(127, 29, 46);
  doc.rect(0, 100, pageWidth, 4, 'F');

  doc.setTextColor(243, 239, 250);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(20);
  doc.text('AJ-GUARD SECURITY AUDIT REPORT', margin, 44);

  doc.setTextColor(184, 174, 203);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.text(
    sanitizePdfText(
      `Target: ${report.target}  |  Files: ${report.files_scanned}  |  Duration: ${report.duration_ms} ms  |  Engine v${report.tool_version}`
    ),
    margin,
    66
  );
  doc.text(sanitizePdfText(`Generated: ${new Date(report.scanned_at).toLocaleString()}`), margin, 82);

  y = 128;

  // Severity Summary Strip
  const boxes: Array<{ label: string; count: number; color: [number, number, number] }> = [
    { label: 'CRITICAL', count: report.summary_counts.critical, color: SEVERITY_COLORS.Critical },
    { label: 'HIGH', count: report.summary_counts.high, color: SEVERITY_COLORS.High },
    { label: 'MEDIUM', count: report.summary_counts.medium, color: SEVERITY_COLORS.Medium },
    { label: 'LOW', count: report.summary_counts.low, color: SEVERITY_COLORS.Low },
  ];
  const gap = 10;
  const boxW = (contentWidth - gap * 3) / 4;

  boxes.forEach((box, idx) => {
    const x = margin + idx * (boxW + gap);
    doc.setFillColor(245, 243, 250);
    doc.roundedRect(x, y, boxW, 54, 4, 4, 'F');
    doc.setFillColor(...box.color);
    doc.rect(x, y, 4, 54, 'F');
    doc.setTextColor(...box.color);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8);
    doc.text(box.label, x + 12, y + 18);
    doc.setTextColor(20, 16, 30);
    doc.setFontSize(18);
    doc.text(String(box.count), x + 12, y + 41);
  });

  y += 74;

  // Scope Line
  doc.setTextColor(65, 55, 85);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  const langs = Object.entries(report.files_by_language)
    .map(([k, v]) => `${k}: ${v}`)
    .join(', ');
  doc.text(
    sanitizePdfText(
      `Languages: ${langs || 'none'}  |  Findings included: ${findings.length} (of ${report.findings.length})`
    ),
    margin,
    y
  );
  y += 22;

  if (findings.length === 0) {
    doc.setFillColor(240, 253, 244);
    doc.roundedRect(margin, y, contentWidth, 44, 4, 4, 'F');
    doc.setTextColor(22, 101, 52);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.text('No vulnerabilities matched the active filter criteria.', margin + 14, y + 26);
  }

  findings.forEach((f, idx) => {
    ensureSpace(150);

    const sevColor = SEVERITY_COLORS[f.severity];
    doc.setDrawColor(218, 210, 232);
    doc.setLineWidth(0.75);
    doc.line(margin, y, pageWidth - margin, y);
    y += 14;

    // Severity Pill + Title
    doc.setFillColor(...sevColor);
    doc.roundedRect(margin, y - 10, 56, 15, 2, 2, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8);
    doc.text(f.severity.toUpperCase(), margin + 6, y);

    doc.setTextColor(20, 16, 30);
    doc.setFontSize(11);
    const titleLines = doc.splitTextToSize(
      sanitizePdfText(`${idx + 1}. ${f.title} (${f.rule_id})`),
      contentWidth - 66
    ) as string[];
    doc.text(titleLines, margin + 64, y);
    y += titleLines.length * 14 + 4;

    // Metadata
    doc.setTextColor(88, 76, 112);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.text(
      sanitizePdfText(
        `${f.cwe_id}  |  ${f.owasp_2025}  |  ${f.file_path}:${f.span.start_line}:${f.span.start_col}`
      ),
      margin,
      y
    );
    y += 15;

    // Risk Explanation
    doc.setTextColor(40, 34, 54);
    doc.setFontSize(9.5);
    const msgLines = doc.splitTextToSize(sanitizePdfText(f.message), contentWidth) as string[];
    ensureSpace(msgLines.length * 12 + 24);
    doc.text(msgLines, margin, y);
    y += msgLines.length * 12 + 6;

    // Snippet Box
    if (f.snippet.trim()) {
      const snipLines = doc.splitTextToSize(
        sanitizePdfText(f.snippet.trim()),
        contentWidth - 16
      ) as string[];
      const boxH = snipLines.length * 11 + 12;
      ensureSpace(boxH + 10);
      doc.setFillColor(244, 241, 249);
      doc.roundedRect(margin, y, contentWidth, boxH, 3, 3, 'F');
      doc.setFont('courier', 'normal');
      doc.setFontSize(8.2);
      doc.setTextColor(45, 32, 70);
      doc.text(snipLines, margin + 8, y + 13);
      y += boxH + 8;
    }

    // Taint Path
    if (f.taint_trace.length > 0) {
      ensureSpace(24 + f.taint_trace.length * 12);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.5);
      doc.setTextColor(127, 29, 46);
      doc.text('Taint Path:', margin, y);
      y += 12;
      doc.setFont('courier', 'normal');
      doc.setFontSize(8);
      doc.setTextColor(55, 45, 75);
      for (const step of f.taint_trace) {
        const line = sanitizePdfText(`-> ${step.file_path}:${step.line} (${step.symbol}) - ${step.note}`);
        const wrapped = doc.splitTextToSize(line, contentWidth - 12) as string[];
        ensureSpace(wrapped.length * 11);
        doc.text(wrapped, margin + 8, y);
        y += wrapped.length * 11;
      }
      y += 4;
    }

    // Remediation
    const remLines = doc.splitTextToSize(
      sanitizePdfText(`Remediation: ${f.remediation.replace(/```[a-z]*\n?/g, '').trim()}`),
      contentWidth
    ) as string[];
    ensureSpace(remLines.length * 11 + 12);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(32, 78, 58);
    doc.text(remLines, margin, y);
    y += remLines.length * 11 + 12;
  });

  const safeTarget = report.target.replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
  doc.save(`aj-gaurd-audit-${safeTarget || 'report'}.pdf`);
}
