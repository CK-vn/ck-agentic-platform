/**
 * Secure T08: the guardrail tools client sends the right requests and never reports a
 * gated write as done before the gate says so. The HTTP layer is mocked at the axios
 * client; this proves the client contract, not the backend.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';

const get = vi.fn();
const post = vi.fn();
vi.mock('../api/client', () => ({
  default: { get: (...a: unknown[]) => get(...a), post: (...a: unknown[]) => post(...a) },
  newIdempotencyKey: () => 'ui-fixed-key-0001',
}));

import { exportFileName, guardrailToolsApi, toolErrorMessage } from '../api/guardrailTools';

beforeEach(() => { get.mockReset(); post.mockReset(); });

describe('guardrailToolsApi', () => {
  it('reads versions, one snapshot and a comparison from the selected id', async () => {
    get.mockResolvedValue({ data: { state: 'live', data: {}, source: {} } });
    await guardrailToolsApi.versions('tpl 1');
    await guardrailToolsApi.version('tpl 1', '3');
    await guardrailToolsApi.compare('tpl 1', '1', 'DRAFT');
    expect(get.mock.calls.map((c) => c[0])).toEqual([
      '/api/v1/guardrails/tpl%201/versions',
      '/api/v1/guardrails/tpl%201/versions/3',
      '/api/v1/guardrails/tpl%201/compare',
    ]);
    expect(get.mock.calls[2][1]).toEqual({ params: { left: '1', right: 'DRAFT' } });
  });

  it('exports exactly the selected version', async () => {
    get.mockResolvedValue({ data: { schema: 'ck.guardrail.export/v1', source: { guardrail_id: 'g1', version: '2' }, config: {}, digest: 'd' } });
    const env = await guardrailToolsApi.exportVersion('t1', '2');
    expect(get).toHaveBeenCalledWith('/api/v1/guardrails/t1/versions/2/export');
    expect(exportFileName(env.source.guardrail_id, env.source.version)).toBe('guardrail-g1-v2.json');
  });

  it('a 202 from import/apply is pending approval, never done', async () => {
    post.mockResolvedValue({ status: 202, data: { approval_request_id: 'cmd-1', status: 'pending', message: 'Waiting for approval. Nothing has been changed in AWS.' } });
    const out = await guardrailToolsApi.applyImport({ envelope: {}, mode: 'create' }, 'ui-key-1');
    expect(out.kind).toBe('pending');
    expect(post).toHaveBeenCalledWith('/api/v1/guardrails/import/apply', { envelope: {}, mode: 'create' }, { headers: { 'Idempotency-Key': 'ui-key-1' } });
  });

  it('a 200 from import/apply carries the executor result and the replay flag', async () => {
    post.mockResolvedValue({ status: 200, data: { approval_request_id: 'cmd-1', result: { guardrail_id: 'g9' }, replayed: true } });
    const out = await guardrailToolsApi.applyImport({ envelope: {}, mode: 'replace', template_id: 't' }, 'k');
    expect(out).toEqual({ kind: 'done', approvalRequestId: 'cmd-1', result: { guardrail_id: 'g9' }, replayed: true });
  });

  it('validateImport is a dry-run POST to /import/validate with no idempotency key', async () => {
    post.mockResolvedValue({ status: 200, data: { valid: false, errors: ['x'] } });
    await guardrailToolsApi.validateImport({ envelope: {}, mode: 'create' });
    expect(post).toHaveBeenCalledWith('/api/v1/guardrails/import/validate', { envelope: {}, mode: 'create' });
  });

  it('Automated Reasoning build status passes the policy ARN as a query and the id in the path', async () => {
    get.mockResolvedValue({ data: { state: 'live', data: { status: 'BUILDING' }, source: {} } });
    await guardrailToolsApi.arBuildStatus('arn:x', 'b-1');
    expect(get).toHaveBeenCalledWith('/api/v1/guardrails/automated-reasoning/builds/b-1', { params: { policy_arn: 'arn:x' } });
  });
});

describe('evaluateCases', () => {
  const draftReq = { kind: 'topics' as const, draft: { name: 'd' }, cases: [{ id: 'c1', text: 'x' }] };

  it('a saved-version test runs at once and sends no idempotency key', async () => {
    post.mockResolvedValue({ status: 200, data: { summary: { total: 1 }, results: [], metrics: null, is_test: true, audit: 'recorded' } });
    const o = await guardrailToolsApi.evaluateCases({ ...draftReq, draft: undefined, target: { template_id: 't', version: '1' } });
    expect(o.kind).toBe('evaluated');
    expect(post.mock.calls[0][2]).toBeUndefined();
  });

  it('an unsaved-draft test is pending on 202 and carries the key; nothing is evaluated', async () => {
    post.mockResolvedValue({ status: 202, data: { approval_request_id: 'cmd-9', status: 'pending', message: 'Waiting for approval. Nothing has been changed in AWS.' } });
    const o = await guardrailToolsApi.evaluateCases(draftReq, 'ui-draft-key');
    expect(o).toEqual({ kind: 'pending', approvalRequestId: 'cmd-9', message: 'Waiting for approval. Nothing has been changed in AWS.' });
    expect(post.mock.calls[0][2]).toEqual({ headers: { 'Idempotency-Key': 'ui-draft-key' } });
  });

  it('an executed draft test returns the evaluation with its audit status; a replay has no per-case results', async () => {
    post.mockResolvedValueOnce({ status: 200, data: { approval_request_id: 'cmd-9', result: { audit: 'incomplete' }, evaluation: { summary: { total: 1 }, results: [] } } });
    const done = await guardrailToolsApi.evaluateCases(draftReq, 'k');
    expect(done.kind === 'evaluated' && done.evaluation.audit).toBe('incomplete');
    post.mockResolvedValueOnce({ status: 200, data: { approval_request_id: 'cmd-9', result: { cases: '1' }, evaluation: null, replayed: true } });
    expect((await guardrailToolsApi.evaluateCases(draftReq, 'k')).kind).toBe('summary_only');
  });
});

describe('Automated Reasoning test workflow client', () => {
  it('starting is gated with a key; 202 is pending, never started', async () => {
    post.mockResolvedValue({ status: 202, data: { approval_request_id: 'cmd-5', status: 'pending' } });
    const o = await guardrailToolsApi.arStartTests({ policy_arn: 'arn:p', build_workflow_id: 'b' }, 'ui-k');
    expect(o.kind).toBe('pending');
    expect(post).toHaveBeenCalledWith('/api/v1/guardrails/automated-reasoning/tests', { policy_arn: 'arn:p', build_workflow_id: 'b' }, { headers: { 'Idempotency-Key': 'ui-k' } });
  });

  it('results and the capability probe use the documented routes', async () => {
    get.mockResolvedValue({ data: { state: 'live', data: {}, source: {} } });
    await guardrailToolsApi.arTestResults('arn:p', 'b');
    await guardrailToolsApi.arCapability(true);
    expect(get).toHaveBeenCalledWith('/api/v1/guardrails/automated-reasoning/tests', { params: { policy_arn: 'arn:p', build_workflow_id: 'b' } });
    expect(get).toHaveBeenCalledWith('/api/v1/guardrails/automated-reasoning/capability', { params: { tests: true } });
  });
});

describe('toolErrorMessage', () => {
  it('prefers the validation errors of an invalid import, then the structured message', () => {
    expect(toolErrorMessage({ detail: { code: 'invalid_import', errors: ['a', 'b'] } })).toBe('a; b');
    expect(toolErrorMessage({ detail: { code: 'capability_blocked', message: 'blocked here' } })).toBe('blocked here');
    expect(toolErrorMessage(new Error('boom'))).toBe('boom');
  });
});
