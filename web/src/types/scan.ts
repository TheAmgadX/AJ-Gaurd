export type Language = 'python' | 'javascript' | 'c' | 'go';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface TextSpan {
  start_byte: number;
  end_byte: number;
  start_line: number;
  start_col: number;
  end_line: number;
  end_col: number;
}

export interface TraceStep {
  file_path: string;
  line: number;
  symbol: string;
  note: string;
}

export interface Finding {
  rule_id: string;
  title: string;
  severity: Severity;
  cwe_id: string;
  owasp_2025: string;
  language: Language;
  file_path: string;
  span: TextSpan;
  snippet: string;
  taint_trace: TraceStep[];
  message: string;
  remediation: string;
  suppressed: boolean;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  suppressed: number;
}

export interface ScanReport {
  tool_version: string;
  scanned_at: string;
  target: string;
  files_scanned: number;
  files_by_language: Partial<Record<Language, number>>;
  duration_ms: number;
  summary_counts: SeverityCounts;
  findings: Finding[];
}

export interface HealthResponse {
  status: string;
  tool_version: string;
  languages: Language[];
}
