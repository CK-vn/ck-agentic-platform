/**
 * Secure T03/T06 frontend: gateway selection, CK tabs and the key lifecycle client.
 *
 * No jsdom here: pure helpers are called directly, components render with
 * renderToStaticMarkup, and the HTTP layer is a recorded fake axios instance.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { codeOnly } from './sourceText';

type Call = { method: string; url: string; body?: unknown; config?: { headers?: Record<string, string> } };
const calls: Call[] = [];
let reply: { status: number; data: unknown } = { status: 200, data: {} };

vi.mock('axios', () => {
  const instance = () => ({
    interceptors: { request: { use: () => 0 } },
    get: async (url: string, config?: Call['config']) => { calls.push({ method: 'GET', url, config }); return reply; },
    post: async (url: string, body: unknown, config?: Call['config']) => { calls.push({ method: 'POST', url, body, config }); return reply; },
    delete: async (url: string, config?: Call['config']) => { calls.push({ method: 'DELETE', url, config }); return reply; },
    put: async () => reply,
  });
  return { default: { create: instance } };
});

const api = await import('../api/llmGateway');
const { selectIntegration } = await import('../hooks/useSecureIntegration');
const IntegrationSelector = (await import('../components/secure/IntegrationSelector')).default;

const integ = (gateway_id: string, region = 'us-east-1') => ({
  id: `sec-${gateway_id.padEnd(16, '0').slice(0, 16)}`, gateway_id, gateway_endpoint: `https://${gateway_id}.example.com`,
  region, langfuse_configured: false, capabilities: {}, rollout_state: 'unknown', binding_version: 1,
});
const A = integ('pilot'), B = integ('main', 'us-west-2');

beforeEach(() => { calls.length = 0; reply = { status: 200, data: {} }; });

describe('choosing a gateway', () => {
  it('scan order never changes the selection', () => {
    expect(selectIntegration([A, B], B.id)).toBe(B);
    expect(selectIntegration([B, A], B.id)).toBe(B);
  });

  it('with several gateways nothing is chosen for the user', () => {
    expect(selectIntegration([A, B], null)).toBeNull();
    expect(selectIntegration([B, A], null)).toBeNull();
  });

  it('a single binding is selected; an unknown requested id selects nothing', () => {
    expect(selectIntegration([A], null)).toBe(A);
    expect(selectIntegration([A, B], 'sec-ffffffffffffffff')).toBeNull();
  });

  it('the selector names region and endpoint of both gateways', () => {
    const html = renderToStaticMarkup(createElement(IntegrationSelector, { list: [B, A], selectedId: null, onSelect: () => {} }));
    expect(html).toContain('pilot · us-east-1 · pilot.example.com');
    expect(html).toContain('main · us-west-2 · main.example.com');
    expect(html.indexOf('main')).toBeLessThan(html.indexOf('pilot')); // sorted by name, not by scan order
  });

  it('the selection lives in the URL, not in browser storage', () => {
    const src = codeOnly(readFileSync(join(__dirname, '..', 'hooks/useSecureIntegration.ts'), 'utf8'));
    expect(src).toContain('useSearchParams');
    expect(src).not.toMatch(/localStorage|sessionStorage/);
  });
});

describe('CK gateway tabs', () => {
  const page = () => codeOnly(readFileSync(join(__dirname, '..', 'components/LLMGateway.tsx'), 'utf8'));

  it('every existing route maps to a tab', () => {
    expect(api.tabFromPath('/secure/llm-gateway')).toBe('overview');
    for (const t of ['models', 'keys', 'spend', 'config', 'playground'] as const) {
      expect(api.tabFromPath(`/secure/llm-gateway/${t}/`)).toBe(t);
    }
    expect(api.tabFromPath('/secure/llm-gateway/audit')).toBe('overview');
  });

  it('tabs render per selected binding, remounted on switch, and never embed a console', () => {
    expect(page()).toContain('key={selected.id}');
    expect(page()).not.toMatch(/<iframe/);
    expect(page()).not.toMatch(/listInstances|instances\.find|instances\[0\]/);
  });

  it('a registry failure is shown as such, never as "no gateway"', () => {
    expect(page()).toMatch(/!registryMeasured && result \?/);
    expect(page()).toContain('registryMeasured && list.length === 0');
  });
});

describe('virtual-key client', () => {
  it('create sends the bounds and an Idempotency-Key, and a 202 is pending, not a key', async () => {
    reply = { status: 202, data: { status: 'pending_approval', approval_request_id: 'cmd-1', write_only_fields: ['key_recipient_session'] } };
    const body = { ...api.DEFAULT_KEY, alias: 'canary', models: ['nova-micro'] };
    const out = await api.secureGatewayApi.createKey(A.id, body, 'idem-0001');
    expect(out.kind).toBe('pending');
    expect(calls[0]).toMatchObject({ method: 'POST', url: `/integrations/${A.id}/virtual-keys`, body });
    expect(calls[0].config?.headers?.['Idempotency-Key']).toBe('idem-0001');
  });

  it('revoke and rotate target one key of one binding', async () => {
    reply = { status: 200, data: { status: 'revoked' } };
    expect((await api.secureGatewayApi.revokeKey(A.id, 'ab'.repeat(32), 'idem-0002')).kind).toBe('done');
    await api.secureGatewayApi.rotateKey(A.id, 'ab'.repeat(32), 'idem-0003');
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      `DELETE /integrations/${A.id}/virtual-keys/${'ab'.repeat(32)}`,
      `POST /integrations/${A.id}/virtual-keys/${'ab'.repeat(32)}/rotate`,
    ]);
  });

  it('the default key is bounded ($1 / 7 days, 10 RPM, 20k TPM) and an unbounded one is refused locally', () => {
    expect(api.DEFAULT_KEY).toMatchObject({ max_budget: 1, duration: '7d', budget_duration: '7d', rpm_limit: 10, tpm_limit: 20000 });
    expect(api.keyCreateErrors({ ...api.DEFAULT_KEY, alias: 'k', models: ['m'] })).toEqual([]);
    expect(api.keyCreateErrors({ ...api.DEFAULT_KEY, alias: 'k', models: [] })).toContain('Choose at least one model');
    expect(api.keyCreateErrors({ ...api.DEFAULT_KEY, alias: 'k', models: ['m'], max_budget: 0 }).length).toBe(1);
    expect(api.keyCreateErrors({ ...api.DEFAULT_KEY, alias: 'k', models: ['m'], rpm_limit: 1.5 }).length).toBe(1);
  });

  it('the issued key is held in component memory only, so a reload cannot show it again', () => {
    const src = codeOnly(readFileSync(join(__dirname, '..', 'components/llm-gateway/VirtualKeys.tsx'), 'utf8'));
    expect(src).toMatch(/useState<\{ alias: string; key: string \} \| null>\(null\)/);
    expect(src).not.toMatch(/localStorage|sessionStorage|indexedDB|document\.cookie|history\.|searchParams/);
  });

  it('a failed key read is unavailable, never an empty table', () => {
    const src = codeOnly(readFileSync(join(__dirname, '..', 'components/llm-gateway/VirtualKeys.tsx'), 'utf8'));
    expect(src).toContain("unavailableResult('litellm'");
    expect(src).not.toMatch(/setKeys\(\[\]\)/);
  });
});

describe('playground', () => {
  const src = () => codeOnly(readFileSync(join(__dirname, '..', 'components/llm-gateway/Playground.tsx'), 'utf8'));

  it('uses the caller\'s own key and never the master key', () => {
    expect(src()).toContain('virtual_key: key');
    expect(src()).not.toMatch(/master/i);
  });

  it('can be cancelled and times out', () => {
    expect(src()).toContain('new AbortController()');
    expect(src()).toMatch(/setTimeout\(\(\) => ctrl\.abort\(\), 60_000\)/);
  });
});
