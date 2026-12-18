import type { HealthResponse, Language, ScanReport } from '../types/scan';

export type LanguageSelection = 'auto' | Language;

async function parseErrorMessage(res: Response): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string };
    if (data?.error) return data.error;
  } catch {
    // Fall back to HTTP status text when body isn't JSON.
  }
  return `Request failed with status ${res.status} ${res.statusText}`;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch('/api/health');
  if (!res.ok) {
    throw new Error(await parseErrorMessage(res));
  }
  return (await res.json()) as HealthResponse;
}

export async function scanCodeSnippet(params: {
  code: string;
  filename?: string;
  language: LanguageSelection;
  includeSuppressed: boolean;
}): Promise<ScanReport> {
  const body = {
    code: params.code,
    filename: params.filename?.trim() || undefined,
    language: params.language === 'auto' ? undefined : params.language,
    include_suppressed: params.includeSuppressed,
  };

  const res = await fetch('/api/scan/code', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(await parseErrorMessage(res));
  }
  return (await res.json()) as ScanReport;
}

export async function scanUploadedFiles(params: {
  files: File[];
  language: LanguageSelection;
  includeSuppressed: boolean;
}): Promise<ScanReport> {
  const form = new FormData();
  form.append('language', params.language);
  form.append('include_suppressed', String(params.includeSuppressed));
  for (const file of params.files) {
    const relName =
      (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    form.append('file', file, relName);
  }

  const res = await fetch('/api/scan/upload', {
    method: 'POST',
    body: form,
  });
  if (!res.ok) {
    throw new Error(await parseErrorMessage(res));
  }
  return (await res.json()) as ScanReport;
}
