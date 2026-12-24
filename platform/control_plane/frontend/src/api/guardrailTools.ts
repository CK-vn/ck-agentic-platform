/**
 * Guardrail authoring tools (Secure T08). Every function is one request to a real backend
 * route that reads or writes a real Bedrock guardrail; nothing here computes a result.
 *
 * Reads return the Secure `SourceResult` (see api/secure.ts): a failed read is
 * `state: 'unavailable'` with `data: null`, never an empty list. Writes go through the
 * approval gate: 202 means "waiting for approval, nothing changed", never success.
 */
import client, { newIdempotencyKey } from './client';
import type { SourceResult } from './secure';

const BASE = '/api/v1/guardrails';

export type GuardrailConfig = Record<string, unknown>;

export interface VersionRow {
  version: string;
  status?: string;
  name?: string;
  description?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface ControlPlaneEvent {
  status: string;
  timestamp: string;
  message?: string | null;
}

export interface VersionList {
  guardrail_id: string;
  versions: VersionRow[];
  control_plane_events: ControlPlaneEvent[];
  history_note: string;
}

export interface Snapshot {
  guardrail_id: string;
  version: string;
  status?: string;
  name?: string;
  created_at?: string | null;
  updated_at?: string | null;
  config: GuardrailConfig;
  digest: string;
  optional_blocks: string[];
}

export interface Change {
  path: string;
  kind: 'added' | 'removed' | 'changed';
  left: unknown;
  right: unknown;
}

export interface Comparison {
  left: Snapshot;
  right: Snapshot;
  changes: Change[];
  identical: boolean;
}

export interface ExportEnvelope {
  schema: string;
  source: { guardrail_id: string; version: string; region: string; exported_at: string };
  config: GuardrailConfig;
  digest: string;
}

export type ImportMode = 'create' | 'replace';

export interface ImportRequest {
  envelope: Record<string, unknown>;
  mode: ImportMode;
  name?: string;
  template_id?: string;
}

export interface ImportReport {
  valid: boolean;
  mode: ImportMode;
  errors: string[];
  warnings: string[];
  preserved: string[];
  config_digest: string | null;
  changes: Change[];
  target: { template_id: string; guardrail_id: string; draft_digest: string } | null;
  name?: string | null;
}

/** Outcome of a gated write. 'pending' = 202, waiting for approval, nothing changed. */
export type GatedOutcome =
  | { kind: 'pending'; approvalRequestId: string; message: string; requiredRole?: string; quorum?: number; expiresAt?: string }
  | { kind: 'done'; approvalRequestId: string; result: Record<string, unknown>; replayed: boolean };

function gated(status: number, data: Record<string, unknown>): GatedOutcome {
  if (status === 202) {
    return {
      kind: 'pending',
      approvalRequestId: String(data.approval_request_id),
      message: String(data.message ?? 'Waiting for approval. Nothing has been changed in AWS.'),
      requiredRole: data.required_role as string | undefined,
      quorum: data.quorum as number | undefined,
      expiresAt: data.expires_at as string | undefined,
    };
  }
  return {
    kind: 'done',
    approvalRequestId: String(data.approval_request_id),
    result: (data.result ?? {}) as Record<string, unknown>,
    replayed: Boolean(data.replayed),
  };
}

const idem = (key: string) => ({ headers: { 'Idempotency-Key': key } });

export const guardrailToolsApi = {
  versions: async (templateId: string): Promise<SourceResult<VersionList>> =>
    (await client.get(`${BASE}/${encodeURIComponent(templateId)}/versions`)).data,

  version: async (templateId: string, version: string): Promise<SourceResult<Snapshot>> =>
    (await client.get(`${BASE}/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(version)}`)).data,

  compare: async (templateId: string, left: string, right: string): Promise<SourceResult<Comparison>> =>
    (await client.get(`${BASE}/${encodeURIComponent(templateId)}/compare`, { params: { left, right } })).data,

  /** The export envelope for exactly this guardrail and version (a real GetGuardrail). */
  exportVersion: async (templateId: string, version: string): Promise<ExportEnvelope> =>
    (await client.get(`${BASE}/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(version)}/export`)).data,

  validateImport: async (req: ImportRequest): Promise<ImportReport> =>
    (await client.post(`${BASE}/import/validate`, req)).data,

  /** `key` identifies ONE user-confirmed import; reuse it for a retry of the same import. */
  applyImport: async (req: ImportRequest, key: string): Promise<GatedOutcome> => {
    const r = await client.post(`${BASE}/import/apply`, req, idem(key));
    return gated(r.status, r.data);
  },

  syncFromAws: async (templateId: string): Promise<{ template: Record<string, unknown>; audit: 'recorded' | 'incomplete' }> =>
    (await client.post(`${BASE}/${encodeURIComponent(templateId)}/sync-from-aws`)).data,

  arCapability: async (tests = false): Promise<SourceResult<{ capability: { name: string; state: string; reason?: string | null }; region: string }>> =>
    (await client.get(`${BASE}/automated-reasoning/capability`, tests ? { params: { tests: true } } : undefined)).data,

  arCreatePolicy: async (body: { name: string; description?: string }, key: string): Promise<GatedOutcome> => {
    const r = await client.post(`${BASE}/automated-reasoning/policies`, body, idem(key));
    return gated(r.status, r.data);
  },

  arStartBuild: async (body: { policy_arn: string; document_text: string; document_name: string }, key: string): Promise<GatedOutcome> => {
    const r = await client.post(`${BASE}/automated-reasoning/builds`, body, idem(key));
    return gated(r.status, r.data);
  },

  arBuildStatus: async (policyArn: string, buildId: string): Promise<SourceResult<{
    build_workflow_id: string; status: string; build_workflow_type: string; created_at?: string; updated_at?: string;
  }>> => (await client.get(`${BASE}/automated-reasoning/builds/${encodeURIComponent(buildId)}`, { params: { policy_arn: policyArn } })).data,

  /**
   * A saved-version test runs at once. An unsaved-draft test creates a temporary AWS
   * resource, so it is gated: the first answer is 202 (nothing exists yet) and, after
   * approval, the SAME request with the SAME `key` runs it. `key` is required for a draft.
   */
  evaluateCases: async (req: EvalRequest, key?: string): Promise<EvalOutcome> => {
    const r = await client.post(`${BASE}/tools/evaluate-cases`, req, key ? idem(key) : undefined);
    if (r.status === 202) {
      return { kind: 'pending', approvalRequestId: String(r.data.approval_request_id), message: String(r.data.message ?? 'Waiting for approval. Nothing has been created.') };
    }
    if ('result' in r.data) { // a gated draft run that has executed
      return r.data.evaluation
        ? { kind: 'evaluated', evaluation: { ...(r.data.evaluation as EvalResponse), audit: r.data.result?.audit } }
        : { kind: 'summary_only', result: r.data.result as Record<string, unknown> };
    }
    return { kind: 'evaluated', evaluation: r.data as EvalResponse };
  },

  /** Deletes only ledgered temporary guardrails, after a strict audit event. */
  reconcileTempDrafts: async (): Promise<{ examined: number; deleted: number; absent: number; failed: number; audit: string }> =>
    (await client.post(`${BASE}/temp-drafts/reconcile`)).data,

  arStartTests: async (body: { policy_arn: string; build_workflow_id: string; test_case_id?: string }, key: string): Promise<GatedOutcome> => {
    const r = await client.post(`${BASE}/automated-reasoning/tests`, body, idem(key));
    return gated(r.status, r.data);
  },

  arTestResults: async (policyArn: string, buildWorkflowId: string): Promise<SourceResult<ArTestResults>> =>
    (await client.get(`${BASE}/automated-reasoning/tests`, { params: { policy_arn: policyArn, build_workflow_id: buildWorkflowId } })).data,
};

export interface ArTestResults {
  policy_arn: string;
  build_workflow_id: string;
  results: { test_case_id: string; expected?: string; run_status: string; run_result?: string; aggregated_findings?: string; updated_at?: string }[];
  by_status: Record<string, number>;
}

export type EvalOutcome =
  | { kind: 'pending'; approvalRequestId: string; message: string }
  | { kind: 'evaluated'; evaluation: EvalResponse }
  | { kind: 'summary_only'; result: Record<string, unknown> };

export interface EvalCase {
  id: string;
  text: string;
  source?: string;
  query?: string;
  expected?: 'blocked' | 'allowed';
}

export interface EvalLabels {
  origin: 'human_annotated' | 'dataset';
  dataset_id: string;
  dataset_version: string;
}

export interface EvalDraft {
  name: string;
  denied_topics?: { name: string; definition: string; examples: string[] }[];
  contextual_grounding?: { enabled: boolean; grounding_threshold: number; relevance_threshold: number };
}

export interface EvalRequest {
  kind: 'topics' | 'grounding';
  target?: { template_id: string; version: string };
  draft?: EvalDraft;
  cases: EvalCase[];
  labels?: EvalLabels;
}

export interface EvalResult {
  id: string;
  action: 'blocked' | 'allowed' | 'error';
  detail?: { topics?: string[]; grounding?: { type: string; score: number; threshold: number; action: string }[] };
  error?: string;
  expected?: 'blocked' | 'allowed';
}

export interface EvalMetrics {
  labeled_cases: number;
  tp: number; fp: number; tn: number; fn: number;
  precision: number | null;
  recall: number | null;
  /** What the requester declared. `verified` is always false: CK does not check labels. */
  labels: EvalLabels & { declared_by_requester: boolean; verified: boolean };
}

export interface EvalResponse {
  kind: string;
  target: { temporary: boolean; version: string; guardrail_id?: string; draft_id?: string; cleanup?: 'done' | 'pending' };
  results: EvalResult[];
  summary: { blocked: number; allowed: number; error: number; total: number };
  metrics: EvalMetrics | null;
  metrics_reason: string | null;
  evaluated_at: string;
  note: string;
  /** Paid test traffic, audited as such. */
  is_test?: boolean;
  /** Saved-version runs: whether the strict terminal audit event was written. */
  audit?: 'recorded' | 'incomplete';
}

export const METRICS_REASON_TEXT: Record<string, string> = {
  no_labels: 'No case carries an expected outcome, so no precision or recall is computed.',
  labels_without_provenance: 'Cases carry expected outcomes but no dataset provenance, so no rate is computed.',
  incomplete_labels: 'Only some cases are labeled. A rate over a partial labeling would be a guess.',
  case_errors: 'At least one case could not be evaluated, so no rate is computed.',
};

export { newIdempotencyKey };

/** Message for a failed tool call, preferring the gate/route's structured detail. */
export function toolErrorMessage(e: unknown, fallback = 'Request failed'): string {
  const err = e as { detail?: unknown; message?: string };
  const d = err?.detail;
  if (d && typeof d === 'object') {
    const o = d as { errors?: unknown; message?: unknown };
    if (Array.isArray(o.errors) && o.errors.length) return o.errors.map(String).join('; ');
    if (o.message) return String(o.message);
  }
  return err?.message || fallback;
}

/** Name of the downloaded file: always the selected guardrail id and version. */
export function exportFileName(guardrailId: string, version: string): string {
  return `guardrail-${guardrailId}-v${version}.json`;
}

/** Save `data` as a JSON file in the browser. Returns the name used. */
export function downloadJson(fileName: string, data: unknown): string {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return fileName;
}
