import { AlertCircle, ChevronDown, Search } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import {
  fetchHealth,
  scanCodeSnippet,
  scanUploadedFiles,
  type LanguageSelection,
} from './api/client';
import { AuditComposer, type InputMode } from './components/AuditComposer';
import { FindingDetail } from './components/FindingDetail';
import { FindingsTable } from './components/FindingsTable';
import { HeaderBar } from './components/HeaderBar';
import { SummaryStrip } from './components/SummaryStrip';
import type { HealthResponse, ScanReport, Severity } from './types/scan';
import { exportAuditReportPdf } from './utils/pdfExport';
import { SAMPLE_PRESETS } from './utils/samplePresets';

export function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [mode, setMode] = useState<InputMode>('paste');
  const [files, setFiles] = useState<File[]>([]);
  const [code, setCode] = useState(SAMPLE_PRESETS[1].code);
  const [filename, setFilename] = useState(SAMPLE_PRESETS[1].filename);
  const [language, setLanguage] = useState<LanguageSelection>(SAMPLE_PRESETS[1].language);
  const [includeSuppressed, setIncludeSuppressed] = useState(false);
  const [composerOpen, setComposerOpen] = useState(true);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);

  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [langFilter, setLangFilter] = useState<LanguageSelection>('auto');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);

  useEffect(() => {
    fetchHealth()
      .then(setHealth)
      .catch(() => setHealth(null));
  }, []);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    const q = searchQuery.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (langFilter !== 'auto' && f.language !== langFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q) ||
        f.cwe_id.toLowerCase().includes(q) ||
        f.file_path.toLowerCase().includes(q) ||
        f.snippet.toLowerCase().includes(q)
      );
    });
  }, [report, severityFilter, langFilter, searchQuery]);

  const selectedFinding = filteredFindings[selectedIndex] ?? null;

  const handleScan = async () => {
    setError(null);
    setLoading(true);
    try {
      const next =
        mode === 'upload'
          ? await scanUploadedFiles({ files, language, includeSuppressed })
          : await scanCodeSnippet({ code, filename, language, includeSuppressed });
      setReport(next);
      setComposerOpen(false);
      setSeverityFilter('ALL');
      setLangFilter('auto');
      setSearchQuery('');
      setSelectedIndex(0);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan request failed');
    } finally {
      setLoading(false);
    }
  };

  const handleReset = () => {
    setReport(null);
    setError(null);
    setFiles([]);
    setSelectedIndex(0);
    setComposerOpen(true);
  };

  const showingComposer = report === null || composerOpen;

  return (
    <div className="app-shell">
      <HeaderBar
        health={health}
        report={report}
        showingComposer={showingComposer}
        onEditInput={() => setComposerOpen(true)}
        onViewResults={() => setComposerOpen(false)}
        onReset={handleReset}
        onExportPdf={() => {
          if (report) void exportAuditReportPdf(report, filteredFindings);
        }}
      />

      {error && (
        <div className="error-banner" role="alert">
          <AlertCircle size={15} style={{ flexShrink: 0 }} aria-hidden="true" />
          <div>{error}</div>
        </div>
      )}

      {showingComposer ? (
        <AuditComposer
          mode={mode}
          onModeChange={setMode}
          files={files}
          onFilesChange={setFiles}
          code={code}
          onCodeChange={setCode}
          filename={filename}
          onFilenameChange={setFilename}
          language={language}
          onLanguageChange={setLanguage}
          includeSuppressed={includeSuppressed}
          onIncludeSuppressedChange={setIncludeSuppressed}
          loading={loading}
          onSubmit={handleScan}
        />
      ) : (
        <div className="results-shell">
          <div className="filter-bar">
            <SummaryStrip
              report={report}
              activeSeverity={severityFilter}
              onSelectSeverity={(sev) => {
                setSeverityFilter(sev);
                setSelectedIndex(0);
              }}
            />

            <div className="filter-controls">
              <div className="search-wrap">
                <Search size={13} color="var(--text-muted)" aria-hidden="true" />
                <input
                  type="search"
                  aria-label="Filter findings by rule, CWE, path, or snippet"
                  placeholder="Filter findings..."
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setSelectedIndex(0);
                  }}
                />
              </div>

              <div className="select-wrap">
                <select
                  aria-label="Filter by language"
                  className="select-field"
                  value={langFilter}
                  onChange={(e) => {
                    setLangFilter(e.target.value as LanguageSelection);
                    setSelectedIndex(0);
                  }}
                >
                  <option value="auto">All languages</option>
                  <option value="python">Python</option>
                  <option value="javascript">JavaScript</option>
                  <option value="go">Go</option>
                  <option value="c">C</option>
                </select>
                <ChevronDown size={13} className="select-chevron" aria-hidden="true" />
              </div>
            </div>
          </div>

          <main className="split-workbench">
            <FindingsTable
              findings={filteredFindings}
              selectedIndex={selectedIndex}
              onSelect={(_, idx) => setSelectedIndex(idx)}
            />
            <FindingDetail finding={selectedFinding} />
          </main>
        </div>
      )}
    </div>
  );
}
