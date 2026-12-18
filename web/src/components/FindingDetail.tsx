import { Check, Copy, ShieldCheck } from 'lucide-react';
import { Fragment, useState } from 'react';
import type { Finding } from '../types/scan';
import { parseRemediationBlocks } from '../utils/remediationMarkdown';
import { CodeEditor } from './CodeEditor';
import { SeverityBadge } from './SeverityBadge';

interface FindingDetailProps {
  finding: Finding | null;
}

function renderInlineCode(text: string) {
  const parts = text.split(/(`[^`]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
      return (
        <code key={idx} className="inline-code">
          {part.slice(1, -1)}
        </code>
      );
    }
    return <Fragment key={idx}>{part}</Fragment>;
  });
}

export function FindingDetail({ finding }: FindingDetailProps) {
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  if (!finding) {
    return (
      <section className="detail-pane" aria-label="Security advisory">
        <div className="empty-state">
          <ShieldCheck size={22} color="var(--text-muted)" aria-hidden="true" />
          <strong>No finding selected</strong>
          <span className="hint-text">
            Choose a finding from the list to review the advisory.
          </span>
        </div>
      </section>
    );
  }

  const remediationBlocks = parseRemediationBlocks(finding.remediation, finding.language);

  const handleCopy = async (text: string, idx: number) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedIdx(idx);
      setTimeout(() => setCopiedIdx((curr) => (curr === idx ? null : curr)), 1500);
    } catch {
      // Ignore clipboard write failure in restricted contexts.
    }
  };

  return (
    <article className="detail-pane" aria-label="Security advisory">
      <div className="advisory-doc">
        <header className="advisory-header">
          <div className="advisory-eyebrow">
            <SeverityBadge severity={finding.severity} />
            <span className="eyebrow-sep" aria-hidden="true">·</span>
            <span className="eyebrow-rule">{finding.rule_id}</span>
            <span className="eyebrow-sep" aria-hidden="true">·</span>
            <span>{finding.cwe_id}</span>
            <span className="eyebrow-sep" aria-hidden="true">·</span>
            <span>{finding.owasp_2025}</span>
            <span className="eyebrow-sep" aria-hidden="true">·</span>
            <span>{finding.language}</span>
          </div>
          <h1 className="advisory-title">{finding.title}</h1>
        </header>

        <section className="advisory-section">
          <div className="section-heading">Code Snippet</div>
          <div className="snippet-loc">
            {finding.file_path}:{finding.span.start_line}:{finding.span.start_col}
          </div>
          <CodeEditor
            value={finding.snippet}
            language={finding.language}
            filename={finding.file_path}
            readOnly
            startLine={finding.span.start_line}
            highlightLine={1}
          />
        </section>

        {finding.taint_trace.length > 0 && (
          <section className="advisory-section">
            <div className="section-heading">
              Taint Path · {finding.taint_trace.length}{' '}
              {finding.taint_trace.length === 1 ? 'step' : 'steps'}
            </div>
            <ol className="trace-timeline">
              {finding.taint_trace.map((step, i) => (
                <li key={`${step.file_path}-${step.line}-${i}`} className="trace-step">
                  <div className="trace-loc">
                    {step.file_path}:{step.line}{' '}
                    <span className="trace-symbol">{step.symbol}</span>
                  </div>
                  <div className="trace-note">{step.note}</div>
                </li>
              ))}
            </ol>
          </section>
        )}

        <section className="advisory-section">
          <div className="section-heading">Risk</div>
          <p className="advisory-prose">{renderInlineCode(finding.message)}</p>
        </section>

        <section className="advisory-section">
          <div className="section-heading">Remediation</div>
          <div className="remediation-stack">
            {remediationBlocks.map((block, idx) =>
              block.kind === 'text' ? (
                <p key={idx} className="advisory-prose">
                  {renderInlineCode(block.content)}
                </p>
              ) : (
                <div key={idx} className="remediation-code-wrap">
                  <div className="remediation-code-header">
                    <span>{block.language}</span>
                    <button
                      type="button"
                      className="copy-btn"
                      onClick={() => void handleCopy(block.content, idx)}
                    >
                      {copiedIdx === idx ? (
                        <>
                          <Check size={12} aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy size={12} aria-hidden="true" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                  <CodeEditor
                    value={block.content}
                    language={block.language}
                    readOnly
                  />
                </div>
              )
            )}
          </div>
        </section>
      </div>
    </article>
  );
}
