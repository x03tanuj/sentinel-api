import type {
  DiffModel,
  Finding,
  MatrixResponse,
  RiskBreakdownData,
  ScanSummary,
} from '../types';

export type MatrixCellState =
  | 'owns'
  | 'allowed-by-role'
  | 'violation'
  | 'denied-as-expected';

export interface MergedMatrixCell {
  resource: string;
  objectId: string;
  owner: string;
  identity: string;
  state: MatrixCellState;
  expectedOutcome: 'ALLOW' | 'DENY';
  actualStatus?: number | null;
  findingId?: string | null;
}

export interface RiskBreakdownView {
  hasBreakdown: boolean;
  score?: number;
  breakdown?: RiskBreakdownData;
}

export interface ReproductionView {
  reproduced: boolean;
  attempts: number;
  downgraded: boolean;
  affectedObjects: string[];
}

export interface SummaryHudCards {
  endpointsAudited: number;
  totalFindings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  hasVerifiedControls: boolean;
  verifiedControls?: number;
}

function formatJsonBody(body: unknown): string | undefined {
  if (body === null || body === undefined) {
    return undefined;
  }
  if (typeof body === 'string') {
    return body;
  }
  try {
    return JSON.stringify(body, null, 2);
  } catch {
    return String(body);
  }
}

export function evidenceToDiffModel(finding: Finding): DiffModel | null {
  const ev = finding.evidence;
  if (!ev) {
    return null;
  }

  const diff = ev.response_diff;
  const baselineHeaders = ev.baseline_response?.headers || {};
  const baselineBodyObj =
    ev.baseline_response?.body && typeof ev.baseline_response.body === 'object'
      ? (ev.baseline_response.body as Record<string, unknown>)
      : null;

  const ownerFromHeader =
    baselineHeaders['x-persona'] || baselineHeaders['X-Persona'] || baselineHeaders['X-Owner'];
  const ownerIdentity =
    (typeof ownerFromHeader === 'string' && ownerFromHeader) ||
    (typeof baselineBodyObj?.owner === 'string' && baselineBodyObj.owner) ||
    'owner';

  const ownerStatus = ev.baseline_response?.status_code;
  const attackerStatus = ev.actual_status ?? ev.attack_response?.status_code ?? 0;
  const expectedStatus = ev.expected_status ?? undefined;
  const statusDivergence = Boolean(
    diff?.status_divergence ?? (expectedStatus !== undefined && attackerStatus !== expectedStatus)
  );

  const hasFullBodies =
    ev.baseline_response?.body !== null &&
    ev.baseline_response?.body !== undefined &&
    ev.attack_response?.body !== null &&
    ev.attack_response?.body !== undefined;

  const maskedFields: Record<string, string> = {
    ...(diff?.masked_sensitive_values || {}),
  };

  const exposedSet = new Set<string>();
  const exposedBySev = diff?.sensitive_fields_exposed || {};
  Object.values(exposedBySev).forEach((fields) => {
    if (Array.isArray(fields)) {
      fields.forEach((f) => exposedSet.add(String(f)));
    }
  });
  Object.keys(maskedFields).forEach((k) => exposedSet.add(k));

  return {
    mode: hasFullBodies ? 'full_bodies' : 'field_list',
    ownerIdentity,
    attackerIdentity: ev.identity,
    ownerStatus,
    attackerStatus,
    expectedStatus,
    statusDivergence,
    ownerBodyFormatted: hasFullBodies ? formatJsonBody(ev.baseline_response?.body) : undefined,
    attackerBodyFormatted: hasFullBodies ? formatJsonBody(ev.attack_response?.body) : undefined,
    maskedFields,
    leakedFieldNames: Array.from(exposedSet),
  };
}

export function riskBreakdown(finding: Finding): RiskBreakdownView {
  const diff = finding.evidence?.response_diff;
  const raw = diff?.risk_breakdown;
  const hasBreakdown = Boolean(
    raw &&
      (raw.impact !== undefined ||
        raw.exploitability !== undefined ||
        raw.data_sensitivity !== undefined ||
        raw.evidence_strength !== undefined)
  );
  const score =
    typeof diff?.risk_score === 'number'
      ? diff.risk_score
      : Math.round((finding.confidence || 0) * 100);

  return {
    hasBreakdown,
    score,
    breakdown: hasBreakdown ? raw : undefined,
  };
}

export function reproductionInfo(finding: Finding): ReproductionView {
  const diff = finding.evidence?.response_diff;
  const repro = diff?.reproduction;
  return {
    reproduced: Boolean(repro?.reproduced),
    attempts: typeof repro?.attempts === 'number' ? repro.attempts : 1,
    downgraded: Boolean(repro?.downgraded ?? diff?.downgraded),
    affectedObjects: Array.isArray(diff?.affected_objects)
      ? diff.affected_objects.map((v) => String(v))
      : [],
  };
}

export function matrixCells(
  matrix: MatrixResponse | undefined | null,
  findings: Finding[] = []
): MergedMatrixCell[] {
  if (!matrix || !Array.isArray(matrix.cells)) {
    return [];
  }

  return matrix.cells.map((cell) => {
    const matchedFinding = findings.find(
      (f) =>
        f.evidence?.identity === cell.identity &&
        (!f.evidence?.object_id || f.evidence.object_id === cell.object_id)
    );

    const isViolation =
      cell.outcome_status?.toUpperCase() === 'VIOLATION' ||
      (cell.expected_outcome === 'DENY' &&
        (Boolean(matchedFinding) ||
          (cell.actual_status !== null &&
            cell.actual_status !== undefined &&
            cell.actual_status < 400)));

    let state: MatrixCellState;
    if (isViolation) {
      state = 'violation';
    } else if (cell.identity === cell.owner) {
      state = 'owns';
    } else if (cell.expected_outcome === 'ALLOW') {
      state = 'allowed-by-role';
    } else {
      state = 'denied-as-expected';
    }

    return {
      resource: cell.resource,
      objectId: cell.object_id,
      owner: cell.owner,
      identity: cell.identity,
      state,
      expectedOutcome: cell.expected_outcome,
      actualStatus: cell.actual_status,
      findingId: matchedFinding?.id ?? cell.finding_id ?? null,
    };
  });
}

export function summaryCards(summary?: ScanSummary | Record<string, unknown> | null): SummaryHudCards {
  const s = (summary || {}) as Record<string, unknown>;
  const bySev = (s.by_severity && typeof s.by_severity === 'object'
    ? (s.by_severity as Record<string, unknown>)
    : {}) as Record<string, unknown>;

  const num = (val: unknown, fallback = 0): number =>
    typeof val === 'number' && !Number.isNaN(val) ? val : fallback;

  const hasVerified = typeof s.verified_controls === 'number';
  return {
    endpointsAudited: num(s.endpoints_audited, 0),
    totalFindings: num(s.total_findings, 0),
    critical: num(s.critical, num(bySev.CRITICAL, 0)),
    high: num(s.high, num(bySev.HIGH, 0)),
    medium: num(s.medium, num(bySev.MEDIUM, 0)),
    low: num(s.low, num(bySev.LOW, 0)),
    info: num(s.info, num(bySev.INFO, 0)),
    hasVerifiedControls: hasVerified,
    verifiedControls: hasVerified ? (s.verified_controls as number) : undefined,
  };
}
