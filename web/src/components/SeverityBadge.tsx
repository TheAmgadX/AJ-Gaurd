import type { Severity } from '../types/scan';

interface SeverityBadgeProps {
  severity: Severity;
}

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  return (
    <span className="sev-indicator" data-severity={severity}>
      <span className="sev-dot" aria-hidden="true" />
      <span>{severity}</span>
    </span>
  );
}
