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

describe('toolErrorMessage', () => {
  it('prefers the validation errors of an invalid import, then the structured message', () => {
    expect(toolErrorMessage({ detail: { code: 'invalid_import', errors: ['a', 'b'] } })).toBe('a; b');
    expect(toolErrorMessage({ detail: { code: 'capability_blocked', message: 'blocked here' } })).toBe('blocked here');
    expect(toolErrorMessage(new Error('boom'))).toBe('boom');
  });
});
