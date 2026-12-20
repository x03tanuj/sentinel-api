const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
  SECURE: 0,
};

export function compareSeverity(a: string, b: string): number {
  const rankA = SEVERITY_RANK[(a || '').toUpperCase()] ?? 0;
  const rankB = SEVERITY_RANK[(b || '').toUpperCase()] ?? 0;
  return rankB - rankA;
}

export function formatDuration(totalSeconds?: number | null): string {
  if (totalSeconds === null || totalSeconds === undefined || Number.isNaN(totalSeconds) || totalSeconds < 0) {
    return '0s';
  }
  const rounded = Math.round(totalSeconds);
  const hours = Math.floor(rounded / 3600);
  const minutes = Math.floor((rounded % 3600) / 60);
  const seconds = rounded % 60;

  if (hours > 0) {
    return `${hours}h ${minutes}m`;
  }
  if (minutes > 0) {
    return seconds > 0 ? `${minutes}m ${seconds}s` : `${minutes}m`;
  }
  return `${seconds}s`;
}

export function hostFromUrl(rawUrl?: string | null): string {
  if (!rawUrl) {
    return '';
  }
  try {
    return new URL(rawUrl).host;
  } catch {
    const trimmed = rawUrl.replace(/^https?:\/\//i, '').split('/')[0];
    return trimmed;
  }
}

export function maskDisplay(value: unknown): string {
  if (value === null || value === undefined) {
    return '';
  }
  return String(value);
}

export function severityColorClass(severity: string): string {
  switch ((severity || '').toUpperCase()) {
    case 'CRITICAL':
      return 'text-severity-critical bg-severity-critical/10 border-severity-critical/40';
    case 'HIGH':
      return 'text-severity-high bg-severity-high/10 border-severity-high/40';
    case 'MEDIUM':
      return 'text-severity-medium bg-severity-medium/10 border-severity-medium/40';
    case 'LOW':
      return 'text-severity-low bg-severity-low/10 border-severity-low/40';
    case 'INFO':
      return 'text-severity-info bg-severity-info/10 border-severity-info/40';
    case 'SECURE':
      return 'text-severity-secure bg-severity-secure/10 border-severity-secure/40';
    default:
      return 'text-slate-300 bg-slate-800/40 border-slate-700';
  }
}

export function methodColorClass(method: string): string {
  switch ((method || '').toUpperCase()) {
    case 'GET':
      return 'text-method-get bg-method-get/10 border-method-get/40';
    case 'POST':
      return 'text-method-post bg-method-post/10 border-method-post/40';
    case 'PUT':
      return 'text-method-put bg-method-put/10 border-method-put/40';
    case 'PATCH':
      return 'text-method-patch bg-method-patch/10 border-method-patch/40';
    case 'DELETE':
      return 'text-method-delete bg-method-delete/10 border-method-delete/40';
    default:
      return 'text-slate-300 bg-slate-800/40 border-slate-700';
  }
}
