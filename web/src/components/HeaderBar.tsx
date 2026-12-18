import { FileDown, Shield } from 'lucide-react';
import type { HealthResponse, ScanReport } from '../types/scan';

interface HeaderBarProps {
  health: HealthResponse | null;
  report: ScanReport | null;
  showingComposer: boolean;
  onEditInput: () => void;
  onViewResults: () => void;
  onReset: () => void;
  onExportPdf: () => void;
}

export function HeaderBar({
  health,
  report,
  showingComposer,
  onEditInput,
  onViewResults,
  onReset,
  onExportPdf,
}: HeaderBarProps) {
  const online = health?.status === 'ok';

  return (
    <header className="top-bar">
      <div className="brand">
        <Shield size={15} className="brand-icon" aria-hidden="true" />
        <span className="brand-title">AJ-Guard</span>
        <span className="brand-context">
          {report
            ? `${report.target} · ${report.files_scanned} ${report.files_scanned === 1 ? 'file' : 'files'} · ${report.duration_ms} ms`
            : 'Static Security Workbench'}
        </span>
      </div>

      <div className="top-actions">
        <span className="engine-status" data-online={online ? 'true' : 'false'}>
          <span className="engine-dot" aria-hidden="true" />
          <span>{online ? `v${health.tool_version}` : 'offline'}</span>
        </span>

        {report && (
          <>
            {showingComposer ? (
              <button type="button" className="btn btn-ghost" onClick={onViewResults}>
                Back to results
              </button>
            ) : (
              <button type="button" className="btn btn-ghost" onClick={onEditInput}>
                Edit input
              </button>
            )}
            <button type="button" className="btn btn-ghost" onClick={onReset}>
              New audit
            </button>
            <button type="button" className="btn btn-primary" onClick={onExportPdf}>
              <FileDown size={13} aria-hidden="true" />
              <span>Export PDF</span>
            </button>
          </>
        )}
      </div>
    </header>
  );
}
