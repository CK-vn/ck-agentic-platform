/**
 * Secure T07 UI contract: the Playground and gateway binding view send real requests and
 * report exactly what the server answered. The axios client is mocked; this proves the client
 * contract and the static render (the vitest environment is node, no DOM), not the backend.
 */
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const get = vi.fn();
const post = vi.fn();
const del = vi.fn();
vi.mock('../api/client', () => ({
  default: { get: (...a: unknown[]) => get(...a), post: (...a: unknown[]) => post(...a), delete: (...a: unknown[]) => del(...a) },
  newIdempotencyKey: () => 'ui-fixed-key-0001',
  guardrailsApi: { list: () => new Promise(() => {}) },
}));

import { OUTCOME_TEXT, STATE_TEXT, secureGuardrailsApi } from '../api/secureGuardrails';
import GuardrailPlayground from '../components/guardrails/GuardrailPlayground';
import GuardrailAssignmentView from '../components/guardrails/GuardrailAssignmentView';

beforeEach(() => { get.mockReset(); post.mockReset(); del.mockReset(); });

describe('secureGuardrailsApi', () => {
  it('evaluate posts the selected template, version and text and returns the server verdict', async () => {
    post.mockResolvedValue({ status: 200, data: { outcome: 'anonymized', transformed_text: 'mail {EMAIL}', gateway_enforcement_proof: false } });
    const r = await secureGuardrailsApi.evaluate({ template_id: 't1', version: '3', direction: 'INPUT', text: 'mail a@b.co', is_test: true });
    expect(post).toHaveBeenCalledWith('/api/v1/secure/guardrails/evaluate',
      { template_id: 't1', version: '3', direction: 'INPUT', text: 'mail a@b.co', is_test: true });
    expect(r.outcome).toBe('anonymized');
    expect(r.gateway_enforcement_proof).toBe(false);
  });

  it('a 202 bind is pending approval, never done, and carries the idempotency key', async () => {
    post.mockResolvedValue({ status: 202, data: { approval_request_id: 'cmd-1', message: 'Waiting for approval.' } });
    const out = await secureGuardrailsApi.bind('int-1', { template_id: 't1', numeric_version: 3, mode: 'enforce', scope: 'global' }, 'k-00000001');
    expect(out.kind).toBe('pending');
    expect(post.mock.calls[0][0]).toBe('/api/v1/secure/integrations/int-1/guardrail-binding');
    expect(post.mock.calls[0][2]).toEqual({ headers: { 'Idempotency-Key': 'k-00000001' } });
  });

  it('rollout and legacy create are gated: no client parameters, 202 is pending', async () => {
    post.mockResolvedValue({ status: 202, data: { approval_request_id: 'cmd-3' } });
    expect((await secureGuardrailsApi.rollout('int-1', 'k-00000003')).kind).toBe('pending');
    expect(post.mock.calls[0][0]).toBe('/api/v1/secure/integrations/int-1/guardrail-binding/rollout');
    expect(post.mock.calls[0][1]).toEqual({});
    expect((await secureGuardrailsApi.create({ name: 'g' }, 'k-00000004')).kind).toBe('pending');
    expect(post.mock.calls[1][2]).toEqual({ headers: { 'Idempotency-Key': 'k-00000004' } });
  });

  it('legacy delete goes through the gate: 202 is pending, 200 is done', async () => {
    del.mockResolvedValueOnce({ status: 202, data: { approval_request_id: 'cmd-2' } });
    expect((await secureGuardrailsApi.remove('t1', 'k-00000002')).kind).toBe('pending');
    del.mockResolvedValueOnce({ status: 200, data: { approval_request_id: 'cmd-2', result: { code: 'deleted' } } });
    expect((await secureGuardrailsApi.remove('t1', 'k-00000002')).kind).toBe('done');
    expect(del.mock.calls[0][1]).toEqual({ headers: { 'Idempotency-Key': 'k-00000002' } });
  });

  it('reads the effective binding of the selected integration', async () => {
    get.mockResolvedValue({ data: { state: 'live', data: { state: 'pending' }, source: {} } });
    await secureGuardrailsApi.effectiveBinding('int 1');
    expect(get).toHaveBeenCalledWith('/api/v1/secure/integrations/int%201/guardrail-binding');
  });
});

describe('outcome and state wording', () => {
  it('anonymized is not a block, an error is not an allow, and nothing claims enforcement', () => {
    expect(OUTCOME_TEXT.anonymized).not.toMatch(/block/i);
    expect(OUTCOME_TEXT.error).not.toMatch(/allow/i);
    for (const t of Object.values(STATE_TEXT)) expect(t).not.toMatch(/\benforced\b/i);
    expect(STATE_TEXT.rollout_failed).toMatch(/failed|different image/);
  });
});

describe('rendered panels', () => {
  it('Playground is a real form, labeled standalone, with no verdict before a call', () => {
    const out = renderToStaticMarkup(createElement(GuardrailPlayground));
    expect(out).toContain('data-testid="guardrail-playground"');
    expect(out).toContain('does not show that gateway requests are protected');
    expect(out).not.toContain('data-testid="playground-result"');
    expect(out).not.toContain('data-source-state="not_configured"');
  });

  it('Assignment view offers global scope only and claims nothing before the read answers', () => {
    get.mockReturnValue(new Promise(() => {}));
    const out = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(GuardrailAssignmentView)));
    expect(out).toContain('data-testid="guardrail-assignment"');
    expect(out).not.toContain('data-testid="binding-state"');
    expect(out).not.toMatch(/team scope|key scope/i);
  });
});
