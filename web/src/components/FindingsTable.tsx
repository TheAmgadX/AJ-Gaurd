import { CheckCircle2 } from 'lucide-react';
import type { Finding } from '../types/scan';
import { SeverityBadge } from './SeverityBadge';

interface FindingsTableProps {
  findings: Finding[];
  selectedIndex: number;
  onSelect: (finding: Finding, index: number) => void;
}

export function FindingsTable({
  findings,
  selectedIndex,
  onSelect,
}: FindingsTableProps) {
  if (findings.length === 0) {
    return (
      <div className="findings-list-pane">
        <div className="empty-state">
          <CheckCircle2 size={22} color="var(--ok-text)" aria-hidden="true" />
          <strong>No matching findings</strong>
          <span className="hint-text">
            Adjust filters or run a new audit.
          </span>
        </div>
      </div>
    );
  }

  return (
    <nav className="findings-list-pane" aria-label="Security findings">
      <ul className="findings-list" role="listbox" aria-label="Discovered findings">
        {findings.map((finding, idx) => {
          const isSelected = idx === selectedIndex;
          return (
            <li
              key={`${finding.rule_id}-${finding.file_path}-${finding.span.start_byte}-${idx}`}
            >
              <button
                type="button"
                role="option"
                className="finding-row-btn"
                aria-selected={isSelected}
                onClick={() => onSelect(finding, idx)}
              >
                <SeverityBadge severity={finding.severity} />
                <div className="finding-row-title">{finding.title}</div>
                <div className="finding-row-sub">
                  {finding.file_path}:{finding.span.start_line} · {finding.cwe_id}
                </div>
              </button>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
