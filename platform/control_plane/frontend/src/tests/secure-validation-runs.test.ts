/**
 * Secure T09: the stored-run client sends the right requests, and the run view renders only what
 * the server measured. The HTTP layer is mocked at the axios client; this proves the client and
 * rendering contract, not the backend.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createElement, type ComponentType } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const get = vi.fn();
const post = vi.fn();
vi.mock('../api/client', () => ({
  default: { get: (...a: unknown[]) => get(...a), post: (...a: unknown[]) => post(...a) },
  newIdempotencyKey: () => 'ui-fixed-key-0001',
}));

import { isFinal, pct, secureJobsApi, type Job, type RunDetail, type RunSummary } from '../api/secureJobs';
import { RunMetrics, RunView } from '../components/guardrails/ValidationRunPanel';
import { SourceState } from '../components/secure/SourceState';
import type { SourceInfo, SourceResult } from '../api/secure';

const html = (c: ComponentType<never> | ComponentType<object>, props: object = {}) =>
  renderToStaticMarkup(createElement(c as ComponentType<object>, props));
const text = (s: string) => s.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');

const SOURCE: SourceInfo = { system: 'ck-secure-operations', region: 'n/a', fetched_at: '2026-12-23T12:00:00Z', complete: true };

const SUMMARY = {
  evaluation_kind: 'offline_labeled', label_origin: 'human_annotated', cases_total: 4,
  states: { done: 4, error: 0, unknown: 0, not_run: 0, pending: 0, dispatched: 0 },
  outcomes: { allowed: 2, blocked: 1, anonymized: 1 }, assessments: { 'topicPolicy:Insider:BLOCKED': 1 }, complete: true,
  path: 'standalone_apply_guardrail', gateway_enforcement_proof: false, model: null, model_reason: 'no model was invoked',
  metrics: {
    kind: 'declared_label_metrics', labeled_cases: 4, positive_class: 'blocked', tp: 1, fp: 0, fn: 0, tn: 3,
    precision: 1, recall: 1, false_positive_rate: null, accuracy: 1,
    matrix: { allowed: { allowed: 2, blocked: 0, anonymized: 0 }, blocked: { allowed: 0, blocked: 1, anonymized: 0 }, anonymized: { allowed: 0, blocked: 0, anonymized: 1 } },
    labels: { origin: 'human_annotated', dataset_id: 'ds-1', dataset_version: 2, declared_by_requester: true, verified: false },
  },
  metrics_reason: null, latency: { count: 4, min_ms: 10, p50_ms: 12, p95_ms: 30, max_ms: 31, total_ms: 64, basis: 'client_wall_clock_around_apply_guardrail' },
  usage_units: { topicPolicyUnits: 4 },
  tokens: null, tokens_reason: 'ApplyGuardrail is billed in text units, not tokens', cost_usd: null, cost_reason: 'no price source is configured',
} as unknown as RunSummary;

function job(over: Partial<Job> = {}): Job {
  return {
    id: 'job-aaaaaaaaaaaaaaaaaaaaaaaa', kind: 'validation:offline_labeled', state: 'succeeded', target_version: 'g1:3',
    target: { guardrail_id: 'g1', version: '3', direction: 'INPUT' },
    requested_by: 'alice@example.com',
    dataset: { dataset_id: 'ds-1', dataset_version: 2, name: 'corpus', evaluation_kind: 'offline_labeled', case_kind: 'content', label_origin: 'human_annotated', labels_declared_by_requester: true },
    is_test: true, budget: {}, planned: { cases: 4, text_units: 4 }, attempts: 1, queued_at: '2026-12-23T12:00:00Z', enqueued_at: '2026-12-23T12:00:01Z',
    enqueue_state: 'sent', started_at: '2026-12-23T12:00:05Z', finished_at: '2026-12-23T12:00:09Z', cancel_requested_at: null, failure_code: null,
    summary: SUMMARY, audit: { requested: 'recorded' }, scores: { state: 'recorded', items: [{ name: 'ck_validation_recall', state: 'recorded', error_code: null }] }, replayed: false,
    ...over,
  };
}

const detail = (j: Job, cases: RunDetail['cases'] = []): SourceResult<RunDetail> => ({ state: 'live', data: { job: j, cases, scores: [] }, source: SOURCE });

beforeEach(() => { get.mockReset(); post.mockReset(); });

describe('secureJobsApi', () => {
  it('creates a dataset and submits a run with the caller-held idempotency keys, and nothing else', async () => {
    post.mockResolvedValue({ status: 202, data: job({ state: 'queued', summary: null }) });
    const decl = { name: 'corpus', evaluation_kind: 'live_traffic' as const, case_kind: 'content' as const, cases: [{ id: 'c1', text: 'hi' }] };
    await secureJobsApi.createDataset(decl, 'ui-k-ds-0001');
    const req = { template_id: 't', version: '3', direction: 'INPUT' as const, dataset_id: 'ds-1', dataset_version: 1 };
    const out = await secureJobsApi.submitRun(req, 'ui-k-run-001');
    expect(post.mock.calls[0]).toEqual(['/api/v1/secure/datasets', decl, { headers: { 'Idempotency-Key': 'ui-k-ds-0001' } }]);
    expect(post.mock.calls[1]).toEqual(['/api/v1/secure/validation-runs', req, { headers: { 'Idempotency-Key': 'ui-k-run-001' } }]);
    expect(out.state).toBe('queued');
    expect(Object.keys(req)).not.toContain('team_id');
  });

  it('reads the run, the list and the job from the server by id', async () => {
    get.mockResolvedValue({ data: { state: 'live', data: null, source: SOURCE } });
    await secureJobsApi.getRun('job x/1');
    await secureJobsApi.listRuns();
    expect(get.mock.calls.map((c) => c[0])).toEqual(['/api/v1/secure/validation-runs/job%20x%2F1', '/api/v1/secure/validation-runs']);
  });

  it('cancel, retry and reconcile are POSTs on the job', async () => {
    post.mockResolvedValue({ status: 200, data: job() });
    await secureJobsApi.cancel('job-1'); await secureJobsApi.retry('job-1'); await secureJobsApi.reconcile('job-1');
    expect(post.mock.calls.map((c) => c[0])).toEqual(['/api/v1/secure/jobs/job-1/cancel', '/api/v1/secure/jobs/job-1/retry', '/api/v1/secure/jobs/job-1/reconcile']);
  });

  it('polling stops only for final states; dead_lettered is not final (it can be retried)', () => {
    expect(['succeeded', 'partial', 'failed', 'cancelled'].every((s) => isFinal(s as Job['state']))).toBe(true);
    expect(['queued', 'running', 'dead_lettered'].some((s) => isFinal(s as Job['state']))).toBe(false);
  });

  it('an undefined rate is never 0%', () => {
    expect(pct(null)).toContain('not defined');
    expect(pct(0)).toBe('0.0%');
  });
});

describe('RunMetrics draws a rate only from server metrics, with the label origin', () => {
  it('no metrics: the reason and no digit', () => {
    for (const reason of ['no_labels', 'cases_not_all_evaluated']) {
      const out = html(RunMetrics as ComponentType<object>, { job: job({ summary: { ...SUMMARY, metrics: null, metrics_reason: reason } }) });
      expect(out).toContain('data-testid="run-metrics-withheld"');
      expect(text(out)).not.toMatch(/\d/);
      expect(out).not.toContain('data-testid="run-metrics"');
    }
  });

  it('labeled metrics name the dataset, say the labels are unverified, and an empty denominator is not 0%', () => {
    const out = text(html(RunMetrics as ComponentType<object>, { job: job() }));
    expect(out).toContain('dataset ds-1 version 2');
    expect(out).toContain('not verified by this control plane');
    expect(out).toContain('Precision 100.0%');
    expect(out).toContain('false-positive rate not defined');
  });

  it('a model judge is agreement, never precision, recall or a false-positive rate', () => {
    const judge = job({ summary: { ...SUMMARY, evaluation_kind: 'model_judge', label_origin: 'model_judge',
      metrics: { kind: 'agreement_with_model_judge', cases: 4, agree: 3, disagree: 1, agreement: 0.75, ground_truth: false, note: 'The expected outcomes came from a model.' } } });
    const out = text(html(RunMetrics as ComponentType<object>, { job: judge }));
    expect(out).toContain('Agreement with the model judge: 75.0% (3 of 4 cases)');
    expect(out).toContain('came from a model');
    expect(out).not.toMatch(/precision|recall|false-positive/i);
  });
});

describe('RunView', () => {
  const noop = () => undefined;

  it('a queued job says nothing was evaluated and shows no case, rate or latency', () => {
    const out = text(html(RunView as ComponentType<object>, { result: detail(job({ state: 'queued', summary: null, started_at: null, finished_at: null })), onChanged: noop }));
    expect(out).toContain('nothing has been evaluated yet');
    expect(out).toContain('Test traffic');
    expect(out).not.toMatch(/Precision|median|%/);
  });

  it('a partial run lists unknown and never-sent cases honestly and withholds the rate', () => {
    const summary = { ...SUMMARY, complete: false, metrics: null, metrics_reason: 'cases_not_all_evaluated', states: { ...SUMMARY.states, done: 1, unknown: 1, not_run: 2 } };
    const cases = [
      { case_id: 'c1', state: 'done' as const, outcome: 'allowed' as const, expected: 'allowed' as const },
      { case_id: 'c2', state: 'unknown' as const, error_code: 'worker_lost_after_dispatch' },
      { case_id: 'c3', state: 'not_run' as const },
    ];
    const out = text(html(RunView as ComponentType<object>, { result: detail(job({ state: 'partial', failure_code: 'worker_lost', summary }), cases), onChanged: noop }));
    expect(out).toContain('Partial. Some cases were not evaluated');
    expect(out).toContain('unknown: it may have been sent');
    expect(out).toContain('never sent');
    expect(out).toContain('At least one case was not evaluated');
    expect(out).not.toMatch(/Precision \d/);
  });

  it('tokens and cost are unavailable with the server reason, billing units are shown as units', () => {
    const out = text(html(RunView as ComponentType<object>, { result: detail(job()), onChanged: noop }));
    expect(out).toContain('Tokens: not available (ApplyGuardrail is billed in text units, not tokens)');
    expect(out).toContain('Cost: not available (no price source is configured)');
    expect(out).toContain('topicPolicyUnits 4');
    expect(out).toContain('measured by this service around each call');
    expect(out).not.toMatch(/\$\d/);
    expect(out).toContain('topicPolicy / Insider / BLOCKED x1');
    expect(out).toContain('does not show that gateway inference is protected');
  });

  it('Langfuse score state is reported as stored, including a failure', () => {
    const out = text(html(RunView as ComponentType<object>, { result: detail(job({ scores: { state: 'failed', items: [{ name: 'ck_validation_recall', state: 'failed', error_code: 'http_401' }] } })), onChanged: noop }));
    expect(out).toContain('Langfuse scores: failed');
    expect(out).toContain('ck_validation_recall failed (http_401)');
  });

  it('offers cancel for a running job and retry for a dead-lettered one, never both', () => {
    const running = html(RunView as ComponentType<object>, { result: detail(job({ state: 'running' })), onChanged: noop });
    expect(running).toContain('Cancel run');
    expect(running).not.toContain('Retry (');
    const dead = html(RunView as ComponentType<object>, { result: detail(job({ state: 'dead_lettered', failure_code: 'dead_lettered' })), onChanged: noop });
    expect(dead).toContain('Retry (cases already sent are not sent again)');
    expect(dead).not.toContain('Cancel run');
  });

  it('an unavailable read mounts nothing: no job, no case, no number', () => {
    const failed: SourceResult<RunDetail> = { state: 'unavailable', data: null, source: { ...SOURCE, complete: false, reason: 'ops_store_throttlingexception' } };
    const out = html(SourceState as ComponentType<object>, { state: failed.state, source: failed.source, children: createElement(RunView as unknown as ComponentType<Record<string, unknown>>, { result: failed, onChanged: noop }) });
    expect(out).toContain('role="alert"');
    expect(out).toContain('not zero');
    expect(out).not.toContain('data-testid="run-detail"');
  });
});
