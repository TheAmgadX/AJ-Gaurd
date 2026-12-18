import { cpp } from '@codemirror/lang-cpp';
import { go } from '@codemirror/lang-go';
import { javascript } from '@codemirror/lang-javascript';
import { python } from '@codemirror/lang-python';
import { HighlightStyle, syntaxHighlighting } from '@codemirror/language';
import { RangeSetBuilder } from '@codemirror/state';
import { Decoration, EditorView, lineNumbers } from '@codemirror/view';
import { tags } from '@lezer/highlight';
import CodeMirror from '@uiw/react-codemirror';
import { useMemo } from 'react';
import type { LanguageSelection } from '../api/client';
import type { Language } from '../types/scan';

interface CodeEditorProps {
  value: string;
  onChange?: (next: string) => void;
  language: LanguageSelection;
  filename?: string;
  readOnly?: boolean;
  fullHeight?: boolean;
  startLine?: number;
  highlightLine?: number;
}

const ajGaurdTheme = EditorView.theme(
  {
    '&': {
      backgroundColor: '#0a080d',
      color: '#ece8f3',
      fontSize: '14px',
      fontFamily: 'var(--font-mono)',
    },
    '.cm-scroller': {
      fontFamily: 'var(--font-mono)',
      lineHeight: '1.65',
    },
    '.cm-content': {
      caretColor: '#f3b8c5',
      paddingBlock: '14px',
    },
    '.cm-line': {
      paddingInline: '16px',
    },
    '.cm-cursor, .cm-dropCursor': {
      borderLeftColor: '#f3b8c5',
      borderLeftWidth: '2px',
    },
    '&.cm-focused': {
      outline: 'none',
    },
    '&.cm-focused .cm-selectionBackground, .cm-selectionBackground, .cm-content ::selection': {
      backgroundColor: '#4e1a2e',
    },
    '.cm-activeLine': {
      backgroundColor: '#15101d',
    },
    '.cm-gutters': {
      backgroundColor: '#0b090f',
      color: '#5f5670',
      borderRight: '1px solid #251e31',
      paddingRight: '4px',
    },
    '.cm-lineNumbers .cm-gutterElement': {
      paddingInline: '14px 10px',
      minWidth: '44px',
      fontVariantNumeric: 'tabular-nums',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'flex-end',
    },
    '.cm-activeLineGutter': {
      backgroundColor: '#171220',
      color: '#c4b5fd',
    },
    '.cm-offending-line': {
      backgroundColor: 'rgba(136, 29, 56, 0.16)',
    },
  },
  { dark: true }
);

const ajGaurdHighlight = syntaxHighlighting(
  HighlightStyle.define([
    { tag: [tags.keyword, tags.operatorKeyword, tags.controlKeyword, tags.moduleKeyword], color: '#c4b5fd' },
    { tag: [tags.definition(tags.function(tags.variableName)), tags.function(tags.variableName), tags.function(tags.propertyName)], color: '#e9d5ff' },
    { tag: [tags.string, tags.special(tags.string)], color: '#fda4af' },
    { tag: [tags.number, tags.bool, tags.null, tags.atom], color: '#fdba74' },
    { tag: [tags.typeName, tags.className, tags.definition(tags.typeName), tags.namespace], color: '#93c5fd' },
    { tag: [tags.variableName, tags.propertyName], color: '#ece8f3' },
    { tag: [tags.comment, tags.lineComment, tags.blockComment], color: '#6d6480', fontStyle: 'italic' },
    { tag: [tags.operator, tags.punctuation, tags.bracket], color: '#8f85a6' },
  ])
);

export function inferEditorLanguage(language: LanguageSelection, filename?: string): Language {
  if (language !== 'auto') return language;
  const lower = (filename ?? '').toLowerCase();
  if (lower.endsWith('.go')) return 'go';
  if (lower.endsWith('.c') || lower.endsWith('.h')) return 'c';
  if (
    lower.endsWith('.js') ||
    lower.endsWith('.jsx') ||
    lower.endsWith('.mjs') ||
    lower.endsWith('.cjs')
  ) {
    return 'javascript';
  }
  return 'python';
}

function buildLineHighlightExtension(value: string, relativeLine?: number) {
  if (!relativeLine || relativeLine < 1) return [];
  const docLines = value.split('\n');
  if (relativeLine > docLines.length) return [];
  let offset = 0;
  for (let i = 0; i < relativeLine - 1; i++) {
    offset += docLines[i].length + 1;
  }
  const builder = new RangeSetBuilder<Decoration>();
  builder.add(offset, offset, Decoration.line({ class: 'cm-offending-line' }));
  return [EditorView.decorations.of(builder.finish())];
}

export function CodeEditor({
  value,
  onChange,
  language,
  filename,
  readOnly = false,
  fullHeight = false,
  startLine = 1,
  highlightLine,
}: CodeEditorProps) {
  const resolved = inferEditorLanguage(language, filename);

  const extensions = useMemo(() => {
    const langExt =
      resolved === 'python'
        ? python()
        : resolved === 'javascript'
          ? javascript({ jsx: true })
          : resolved === 'go'
            ? go()
            : cpp();

    const gutterExt = lineNumbers({
      formatNumber: (n) => String(n + startLine - 1),
    });

    const tintExt = readOnly ? buildLineHighlightExtension(value, highlightLine) : [];

    return readOnly
      ? [langExt, gutterExt, ajGaurdHighlight, ...tintExt]
      : [langExt, gutterExt, ajGaurdHighlight, EditorView.lineWrapping];
  }, [resolved, startLine, readOnly, value, highlightLine]);

  return (
    <div
      className={`code-editor-shell ${readOnly ? 'readonly' : ''} ${fullHeight ? 'full-height' : ''}`}
    >
      <CodeMirror
        value={value}
        onChange={onChange}
        theme={ajGaurdTheme}
        extensions={extensions}
        editable={!readOnly}
        readOnly={readOnly}
        height={fullHeight ? '100%' : 'auto'}
        basicSetup={{
          lineNumbers: false,
          foldGutter: false,
          highlightActiveLine: !readOnly,
          highlightActiveLineGutter: !readOnly,
          autocompletion: !readOnly,
        }}
      />
    </div>
  );
}
