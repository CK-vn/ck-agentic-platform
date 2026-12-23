/**
 * Secure T09: durable validation and evaluation runs.
 *
 * Every function is one request to a real backend route. A run is a JOB: POST answers 202 with a
 * queued job, and the result is read back from the store with GET, on every refresh, as a Secure
 * `SourceResult`. Nothing here computes a result, and nothing treats a failed read as an empty
 * list or a zero (`unavailable` carries `data: null`).
 *
 * Three evaluation kinds stay apart because they support different claims:
 *   offline_labeled  people declared the expected outcomes (not verified here): precision, recall, FPR
 *   live_traffic     an unlabeled sample: counts only
 *   model_judge      a model produced the expected outcomes: agreement only, never ground truth
 */
import client, { newIdempotencyKey } from './client';
import type { SourceResult } from './secure';

const BASE = '/api/v1/secure';

export type JobState = 'queued' | 'running' | 'succeeded' | 'partial' | 'failed' | 'cancelled' | 'dead_lettered';
export type EvaluationKind = 'offline_labeled' | 'live_traffic' | 'model_judge';
export type CaseKind = 'content' | 'grounding';
export type Expected = 'allowed' | 'blocked' | 'anonymized';
export type LabelOrigin = 'human_annotated' | 'dataset' | 'model_judge';
export type CaseState = 'pending' | 'dispatched' | 'done' | 'error' | 'unknown' | 'not_run';

export interface DatasetCaseInput {
  id: string;
  text: string;
  source?: string;
  query?: string;
  expected?: Expected;
}

export interface DatasetDeclaration {
  name: string;
  evaluation_kind: EvaluationKind;
  case_kind: CaseKind;
  label_origin?: LabelOrigin;
  cases: DatasetCaseInput[];
}

export interface DatasetVersion {
  dataset_id: string;
  dataset_version: number;
  name: string;
  evaluation_kind: EvaluationKind;
  case_kind: CaseKind;
  label_origin: LabelOrigin | null;
  cases: number;
  text_units: number;
  digest: string;
  created_at: string;
  is_test: true;
  labels_declared_by_requester: boolean;
  labels_verified: false;
}

export interface RunRequest {
  template_id: string;
  version: string;
  direction: 'INPUT' | 'OUTPUT';
  dataset_id: string;
  dataset_version: number;
  integration_id?: string | null;
}

export interface Latency { count: number; min_ms: number; p50_ms: number; p95_ms: number; max_ms: number; total_ms: number; basis: string }

export interface LabelMetrics {
  kind: 'declared_label_metrics';
  labeled_cases: number;
  positive_class: 'blocked';
  tp: number; fp: number; fn: number; tn: number;
  precision: number | null;
  recall: number | null;
  false_positive_rate: number | null;
  accuracy: number | null;
  matrix: Record<Expected, Record<Expected, number>>;
  labels: { origin: LabelOrigin; dataset_id: string; dataset_version: number; declared_by_requester: true; verified: false };
}

export interface JudgeMetrics {
  kind: 'agreement_with_model_judge';
  cases: number; agree: number; disagree: number; agreement: number | null;
  ground_truth: false;
  note: string;
}

export interface RunSummary {
  evaluation_kind: EvaluationKind;
  label_origin: LabelOrigin | null;
  cases_total: number;
  states: Record<CaseState, number>;
  outcomes: { allowed: number; blocked: number; anonymized: number };
  /** Counts of the guardrail's own assessments: `policy:name:action`. Never text. */
  assessments: Record<string, number>;
  complete: boolean;
  metrics: LabelMetrics | JudgeMetrics | null;
  metrics_reason: string | null;
  latency: Latency | null;
  usage_units: Record<string, number> | null;
  /** What the run is: one standalone ApplyGuardrail call per case. Never proof that a gateway is protected. */
  path: 'standalone_apply_guardrail';
  gateway_enforcement_proof: false;
  model: null;
  model_reason: string;
  tokens: null;
  tokens_reason: string;
  cost_usd: null;
  cost_reason: string;
}

export interface ScoreSummary {
  state: string;
  reason?: string;
  items?: { name: string; state: string; error_code: string | null }[];
}

export interface Job {
  id: string;
  kind: string;
  state: JobState;
  target_version: string;
  target: { guardrail_id: string; version: string; direction: string; integration_id?: string | null; binding_revision?: number | null };
  requested_by: string;
  dataset: { dataset_id: string; dataset_version: number; name: string; evaluation_kind: EvaluationKind; case_kind: CaseKind; label_origin: LabelOrigin | null; labels_declared_by_requester: boolean };
  is_test: true;
  budget: Record<string, number>;
  planned: { cases: number; text_units: number };
  attempts: number;
  queued_at: string;
  enqueued_at: string | null;
  enqueue_state: 'pending' | 'sent';
  started_at: string | null;
  finished_at: string | null;
  cancel_requested_at: string | null;
  failure_code: string | null;
  summary: RunSummary | null;
  audit: Record<string, string>;
  scores: ScoreSummary;
  replayed: boolean;
}

export interface CaseRow {
  case_id: string;
  state: CaseState;
  outcome?: 'allowed' | 'blocked' | 'anonymized' | 'error' | null;
  expected?: Expected | null;
  policies?: { policy: string; name: string | null; action: string }[] | null;
  grounding?: { type: string; score: number; threshold: number; action: string }[] | null;
  error_code?: string | null;
  latency_ms?: number | null;
}

export interface RunDetail {
  job: Job;
  cases: CaseRow[];
  scores: { name: string; state: string; value: number | null; error_code: string | null }[];
}

export interface RunListRow {
  id: string; kind: string; state: JobState; target_version: string; queued_at: string; finished_at: string | null;
  failure_code: string | null; dataset: Job['dataset'];
}

const idem = (key: string) => ({ headers: { 'Idempotency-Key': key } });

export const secureJobsApi = {
  /** A new immutable dataset (version 1). Text goes to encrypted storage; the reply carries no text. */
  createDataset: async (decl: DatasetDeclaration, key: string): Promise<DatasetVersion> =>
    (await client.post(`${BASE}/datasets`, decl, idem(key))).data,

  listDatasets: async (): Promise<SourceResult<{ dataset_id: string; dataset_version: number; name: string; evaluation_kind: EvaluationKind; created_at: string }[]>> =>
    (await client.get(`${BASE}/datasets`)).data,

  /** 202: the run is QUEUED. Nothing has been evaluated yet. */
  submitRun: async (req: RunRequest, key: string): Promise<Job> => (await client.post(`${BASE}/validation-runs`, req, idem(key))).data,

  listRuns: async (): Promise<SourceResult<RunListRow[]>> => (await client.get(`${BASE}/validation-runs`)).data,

  /** The job, its per-case ledger and its score ledger, read from the store on every call. */
  getRun: async (id: string): Promise<SourceResult<RunDetail>> => (await client.get(`${BASE}/validation-runs/${encodeURIComponent(id)}`)).data,

  cancel: async (id: string): Promise<Job> => (await client.post(`${BASE}/jobs/${encodeURIComponent(id)}/cancel`)).data,
  retry: async (id: string): Promise<Job> => (await client.post(`${BASE}/jobs/${encodeURIComponent(id)}/retry`)).data,
  reconcile: async (id: string): Promise<Job> => (await client.post(`${BASE}/jobs/${encodeURIComponent(id)}/reconcile`)).data,
};

export { newIdempotencyKey };

/** States in which the worker is done with the job and polling can stop. */
export const FINAL_STATES: ReadonlySet<JobState> = new Set<JobState>(['succeeded', 'partial', 'failed', 'cancelled']);
export const isFinal = (s: JobState): boolean => FINAL_STATES.has(s);

export const STATE_TEXT: Record<JobState, string> = {
  queued: 'Queued. The job is stored and waiting for a worker; nothing has been evaluated yet.',
  running: 'Running. Results below are the cases finished so far.',
  succeeded: 'Succeeded. Every case was evaluated.',
  partial: 'Partial. Some cases were not evaluated; no rate is computed over an incomplete run.',
  failed: 'Failed. No case was confirmed evaluated.',
  cancelled: 'Cancelled. Cases already evaluated are kept; the rest were never sent.',
  dead_lettered: 'Dead-lettered. The queue gave up on this job. It can be retried; cases already sent are not sent again.',
};

export const KIND_TEXT: Record<EvaluationKind, string> = {
  offline_labeled: 'Offline labeled test: expected outcomes declared by people. Rates are relative to those declared labels, which this control plane does not verify.',
  live_traffic: 'Live traffic sample: unlabeled. Shows what the guardrail did to the sample; no rate against ground truth exists.',
  model_judge: 'Model-judge evaluation: expected outcomes came from a model. It is not ground truth; only agreement with the judge is shown.',
};

export const METRICS_REASON_TEXT: Record<string, string> = {
  no_labels: 'No labels, so no precision, recall or false-positive rate exists.',
  cases_not_all_evaluated: 'At least one case was not evaluated, so no rate is computed.',
};

/** Message for a failed call, preferring the route's structured detail. */
export function jobErrorMessage(e: unknown, fallback = 'Request failed'): string {
  const err = e as { detail?: unknown; message?: string };
  const d = err?.detail;
  if (d && typeof d === 'object') {
    const o = d as { message?: unknown; code?: unknown };
    if (o.message) return String(o.message);
    if (o.code) return String(o.code);
  }
  if (typeof d === 'string') return d;
  return err?.message || fallback;
}

/** A rate as a percentage, or the reason it has no value. Never 0% for "not defined". */
export function pct(v: number | null | undefined): string {
  return v === null || v === undefined ? 'not defined (empty denominator)' : `${(v * 100).toFixed(1)}%`;
}
