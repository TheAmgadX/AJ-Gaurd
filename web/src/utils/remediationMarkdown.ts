import type { Language } from '../types/scan';

export type RemediationSegment =
  | { kind: 'text'; content: string }
  | { kind: 'code'; language: Language; content: string };

function mapFenceLanguage(raw: string, fallback: Language): Language {
  const norm = raw.trim().toLowerCase();
  if (norm === 'py' || norm === 'python') return 'python';
  if (norm === 'js' || norm === 'jsx' || norm === 'javascript' || norm === 'ts') {
    return 'javascript';
  }
  if (norm === 'go' || norm === 'golang') return 'go';
  if (norm === 'c' || norm === 'cpp' || norm === 'h') return 'c';
  return fallback;
}

/** Split markdown remediation guidance into prose paragraphs and syntax-tagged code fences. */
export function parseRemediationBlocks(
  raw: string,
  fallbackLanguage: Language
): RemediationSegment[] {
  const segments: RemediationSegment[] = [];
  const fenceRe = /```([a-zA-Z0-9_-]*)\r?\n([\s\S]*?)```/g;
  let lastIndex = 0;

  for (const match of raw.matchAll(fenceRe)) {
    const start = match.index ?? 0;
    if (start > lastIndex) {
      const prose = raw.slice(lastIndex, start).trim();
      if (prose) {
        segments.push({ kind: 'text', content: prose });
      }
    }
    const langTag = match[1] ?? '';
    const code = (match[2] ?? '').replace(/\n+$/, '');
    if (code.trim()) {
      segments.push({
        kind: 'code',
        language: mapFenceLanguage(langTag, fallbackLanguage),
        content: code,
      });
    }
    lastIndex = start + match[0].length;
  }

  if (lastIndex < raw.length) {
    const tail = raw.slice(lastIndex).replace(/```/g, '').trim();
    if (tail) {
      segments.push({ kind: 'text', content: tail });
    }
  }

  return segments;
}
