import { ChevronDown, Code2, FileArchive, X } from 'lucide-react';
import { useId, useRef, useState } from 'react';
import type { LanguageSelection } from '../api/client';
import { SAMPLE_PRESETS } from '../utils/samplePresets';
import { CodeEditor } from './CodeEditor';

export type InputMode = 'upload' | 'paste';

interface AuditComposerProps {
  mode: InputMode;
  onModeChange: (mode: InputMode) => void;
  files: File[];
  onFilesChange: (files: File[]) => void;
  code: string;
  onCodeChange: (code: string) => void;
  filename: string;
  onFilenameChange: (name: string) => void;
  language: LanguageSelection;
  onLanguageChange: (lang: LanguageSelection) => void;
  includeSuppressed: boolean;
  onIncludeSuppressedChange: (val: boolean) => void;
  loading: boolean;
  onSubmit: () => void;
}

export function AuditComposer({
  mode,
  onModeChange,
  files,
  onFilesChange,
  code,
  onCodeChange,
  filename,
  onFilenameChange,
  language,
  onLanguageChange,
  includeSuppressed,
  onIncludeSuppressedChange,
  loading,
  onSubmit,
}: AuditComposerProps) {
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const langSelectId = useId();
  const filenameInputId = useId();

  const addSelectedFiles = (incoming: FileList | null) => {
    if (!incoming || incoming.length === 0) return;
    const merged = [...files];
    for (const file of Array.from(incoming)) {
      if (!merged.some((f) => f.name === file.name && f.size === file.size)) {
        merged.push(file);
      }
    }
    onFilesChange(merged);
  };

  const activePreset = SAMPLE_PRESETS.find((p) => p.code === code)?.id ?? '';
  const lineCount = code ? code.split('\n').length : 0;
  const canSubmit =
    !loading && (mode === 'upload' ? files.length > 0 : code.trim().length > 0);

  return (
    <main className="ide-shell" aria-label="Security scan workbench">
      <div className="ide-body">
        <aside className="ide-rail" aria-label="Workbench controls">
          <div className="rail-section">
            <div className="rail-heading">Input</div>
            <div className="rail-nav" role="tablist" aria-label="Input method">
              <button
                type="button"
                role="tab"
                className="rail-item"
                aria-selected={mode === 'paste'}
                onClick={() => onModeChange('paste')}
              >
                <Code2 size={14} aria-hidden="true" />
                <span>Code</span>
              </button>
              <button
                type="button"
                role="tab"
                className="rail-item"
                aria-selected={mode === 'upload'}
                onClick={() => onModeChange('upload')}
              >
                <FileArchive size={14} aria-hidden="true" />
                <span>Upload ZIP</span>
              </button>
            </div>
          </div>

          <div className="rail-section">
            <div className="rail-heading">Target</div>
            {mode === 'paste' && (
              <div className="rail-field">
                <label htmlFor={filenameInputId} className="rail-label">
                  Filename
                </label>
                <input
                  id={filenameInputId}
                  type="text"
                  className="rail-input"
                  placeholder="handler.go"
                  value={filename}
                  onChange={(e) => onFilenameChange(e.target.value)}
                />
              </div>
            )}

            <div className="rail-field">
              <label htmlFor={langSelectId} className="rail-label">
                Language
              </label>
              <div className="select-wrap" style={{ inlineSize: '100%' }}>
                <select
                  id={langSelectId}
                  className="select-field"
                  style={{ inlineSize: '100%' }}
                  value={language}
                  onChange={(e) => onLanguageChange(e.target.value as LanguageSelection)}
                >
                  <option value="auto">Auto-detect</option>
                  <option value="python">Python</option>
                  <option value="javascript">JavaScript</option>
                  <option value="go">Go</option>
                  <option value="c">C</option>
                </select>
                <ChevronDown size={13} className="select-chevron" aria-hidden="true" />
              </div>
            </div>

            <label className="rail-checkbox">
              <input
                type="checkbox"
                checked={includeSuppressed}
                onChange={(e) => onIncludeSuppressedChange(e.target.checked)}
              />
              <span>Include suppressed</span>
            </label>
          </div>

          {mode === 'paste' && (
            <div className="rail-section">
              <div className="rail-heading">Samples</div>
              <div className="rail-nav" aria-label="Sample presets">
                {SAMPLE_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    className="rail-preset"
                    data-active={activePreset === preset.id ? 'true' : 'false'}
                    onClick={() => {
                      onCodeChange(preset.code);
                      onFilenameChange(preset.filename);
                      onLanguageChange(preset.language);
                    }}
                  >
                    <span>{preset.label}</span>
                    <span className="rail-preset-ext">{preset.filename}</span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </aside>

        <section className="ide-canvas" aria-label="Editor canvas">
          {mode === 'paste' ? (
            <CodeEditor
              value={code}
              onChange={onCodeChange}
              language={language}
              filename={filename}
              fullHeight
            />
          ) : (
            <div
              className="open-drop-canvas"
              data-dragging={dragging ? 'true' : 'false'}
              role="button"
              tabIndex={0}
              aria-label="Drop source files or ZIP archives here, or press Enter to browse"
              onClick={() => fileInputRef.current?.click()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                addSelectedFiles(e.dataTransfer.files);
              }}
            >
              <input
                ref={fileInputRef}
                type="file"
                multiple
                accept=".py,.pyw,.js,.jsx,.mjs,.cjs,.c,.h,.go,.zip"
                className="sr-only"
                onChange={(e) => {
                  addSelectedFiles(e.target.files);
                  e.target.value = '';
                }}
              />
              <div className="open-drop-title">Drop a .zip archive or source files</div>
              <p className="open-drop-sub">
                Click anywhere in this pane to browse. Supports cross-file taint analysis across
                Python, JavaScript, Go, and C.
              </p>

              {files.length > 0 && (
                <div
                  className="open-drop-files"
                  aria-label="Selected files"
                  onClick={(e) => e.stopPropagation()}
                >
                  {files.map((file, idx) => (
                    <div key={`${file.name}-${file.size}`} className="queued-file-row">
                      <span>{file.name}</span>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                        <span className="hint-text">
                          {Math.max(1, Math.round(file.size / 1024))} KB
                        </span>
                        <button
                          type="button"
                          className="chip-remove"
                          aria-label={`Remove ${file.name}`}
                          onClick={() => onFilesChange(files.filter((_, i) => i !== idx))}
                        >
                          <X size={13} aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      <footer className="ide-statusbar">
        <div className="status-mono">
          {mode === 'paste'
            ? `Local analysis · ${lineCount} lines`
            : `Local analysis · ${files.length} ${files.length === 1 ? 'file' : 'files'} queued`}
        </div>

        <button
          type="button"
          className="btn btn-primary"
          disabled={!canSubmit}
          onClick={onSubmit}
        >
          {loading ? 'Scanning...' : 'Run audit'}
        </button>
      </footer>
    </main>
  );
}
