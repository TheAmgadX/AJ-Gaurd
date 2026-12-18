import type { ScanReport, Severity } from '../types/scan';

interface SummaryStripProps {
  report: ScanReport;
  activeSeverity: Severity | 'ALL';
  onSelectSeverity: (sev: Severity | 'ALL') => void;
}

export function SummaryStrip({
  report,
  activeSeverity,
  onSelectSeverity,
}: SummaryStripProps) {
  const { summary_counts: c } = report;
  const total = report.findings.length;

  const items: Array<{ severity: Severity; count: number }> = [
    { severity: 'Critical', count: c.critical },
    { severity: 'High', count: c.high },
    { severity: 'Medium', count: c.medium },
    { severity: 'Low', count: c.low },
  ];

  return (
    <div className="severity-tabs" role="group" aria-label="Filter by severity">
      <button
        type="button"
        className="sev-tab"
        aria-pressed={activeSeverity === 'ALL'}
        onClick={() => onSelectSeverity('ALL')}
      >
        <span>All</span>
        <span className="sev-count">{total}</span>
      </button>

      {items.map(({ severity, count }) => (
        <button
          key={severity}
          type="button"
          className="sev-tab"
          data-sev={severity}
          aria-pressed={activeSeverity === severity}
          onClick={() => onSelectSeverity(activeSeverity === severity ? 'ALL' : severity)}
        >
          <span>{severity}</span>
          <span className="sev-count">{count}</span>
        </button>
      ))}
    </div>
  );
}
