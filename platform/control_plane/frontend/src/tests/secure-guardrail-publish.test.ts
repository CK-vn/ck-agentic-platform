/**
 * Publishing a guardrail version, and telling a template ID from a Bedrock guardrail ID.
 * The API is mocked at the axios client; the answers are the ones the routes give.
 */
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const post = vi.fn();
vi.mock('../api/client', async (original) => ({ ...(await original<object>()), default: { post: (...a: unknown[]) => post(...a) } }));

import { PublishStatus } from '../components/guardrails/GuardrailPublishPanel';
import {
  bedrockReferenceProblem, isVersionNumber, optionLabel, readyVersions, resolveSelection, versionText,
} from '../components/guardrails/guardrailIdentity';
import { forgetPublish, savedPublish, sendPublish, type PublishState } from '../components/guardrails/publishFlow';

const T = '11111111-2222-4333-8444-555555555555';
const BEDROCK = 'abc123def456';

function memory() {
  const m = new Map<string, string>();
  return { m, getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) };
}
const pending = (over = {}) => ({ status: 202, data: {
  approval_request_id: 'cmd-1', status: 'pending', required_role: 'admin', quorum: 1, expires_at: '2999-01-01T00:00:00Z', message: 'Waiting', ...over } });
const done = (version: unknown) => ({ status: 200, data: { approval_request_id: 'cmd-1', result: { guardrail_version: version } } });
const refusal = (status: number | undefined, detail?: unknown) => Object.assign(new Error('refused'), { status, detail });
const keyOf = (call: number) => (post.mock.calls[call][2] as { headers: Record<string, string> }).headers['Idempotency-Key'];

beforeEach(() => post.mockReset());

describe('publish: ask, wait, resume', () => {
  it('sends nothing until it is asked to, whatever is saved', async () => {
    const store = memory();
    expect(savedPublish(store, T)).toEqual({ kind: 'idle' });
    post.mockResolvedValueOnce(pending());
    await sendPublish(store, T);
    expect(savedPublish(store, T)).toMatchObject({ kind: 'waiting', requestId: 'cmd-1' });
    expect(post).toHaveBeenCalledTimes(1);
  });

  it('a pending answer is not a published version; the same key finishes it after approval', async () => {
    const store = memory();
    post.mockResolvedValueOnce(pending());
    expect(await sendPublish(store, T)).toMatchObject({ kind: 'waiting', requestId: 'cmd-1', requiredRole: 'admin', quorum: 1 });
    post.mockResolvedValueOnce(pending());
    expect((await sendPublish(store, T)).kind).toBe('waiting');
    post.mockResolvedValueOnce(done('3'));
    expect(await sendPublish(store, T)).toEqual({ kind: 'published', version: '3' });
    expect(post.mock.calls[0][0]).toBe(`/api/v1/guardrails/${T}/publish`);
    expect(new Set([keyOf(0), keyOf(1), keyOf(2)]).size).toBe(1);

    post.mockResolvedValueOnce(pending());
    await sendPublish(store, T);
    expect(keyOf(3)).not.toBe(keyOf(0));
  });

  it('keeps one request per template', async () => {
    const store = memory();
    post.mockResolvedValue(pending());
    await sendPublish(store, T);
    expect(savedPublish(store, 'another')).toEqual({ kind: 'idle' });
    await sendPublish(store, 'another');
    expect(keyOf(1)).not.toBe(keyOf(0));
  });

  it.each(['denied', 'expired', 'cancelled'])('a %s request published nothing, and the next one is new', async (status) => {
    const store = memory();
    post.mockResolvedValueOnce(pending());
    await sendPublish(store, T);
    post.mockRejectedValueOnce(refusal(409, { code: 'intent_not_executable', status, execution_state: 'none', message: 'm' }));
    const out = await sendPublish(store, T);
    expect(out).toMatchObject({ kind: 'refused' });
    expect((out as { message: string }).message).toMatch(/Nothing was published/);
    expect(savedPublish(store, T)).toEqual({ kind: 'idle' });
  });

  it('a request that expired while it waited is not shown as waiting', async () => {
    const store = memory();
    post.mockResolvedValueOnce(pending({ expires_at: '2001-01-01T00:00:00Z' }));
    expect((await sendPublish(store, T)).kind).toBe('refused');
    expect(savedPublish(store, T)).toEqual({ kind: 'idle' });
  });

  it('a guardrail that changed after the request needs a new request', async () => {
    const store = memory();
    post.mockRejectedValueOnce(refusal(409, { code: 'idempotency_conflict', message: 'm' }));
    expect(await sendPublish(store, T)).toEqual({ kind: 'changed' });
    expect(savedPublish(store, T)).toEqual({ kind: 'idle' });
  });

  it.each([
    ['the call', { code: 'command_outcome_unknown', approval_request_id: 'cmd-1' }],
    ['a run that never reported back', { code: 'intent_not_executable', status: 'approved', execution_state: 'claimed' }],
  ])('an unknown outcome of %s stays unknown after a reload', async (_what, detail) => {
    const store = memory();
    post.mockResolvedValueOnce(pending());
    await sendPublish(store, T);
    post.mockRejectedValueOnce(refusal(502, detail));
    expect(await sendPublish(store, T)).toEqual({ kind: 'unknown', requestId: 'cmd-1' });
    expect(savedPublish(store, T)).toEqual({ kind: 'unknown', requestId: 'cmd-1' });
    forgetPublish(store, T);
    expect(savedPublish(store, T)).toEqual({ kind: 'idle' });
  });

  it('a success without a version number is not reported as published', async () => {
    post.mockResolvedValueOnce(done('DRAFT'));
    expect((await sendPublish(memory(), T)).kind).toBe('unknown');
  });

  it('a lost answer is retried with the same key', async () => {
    const store = memory();
    post.mockRejectedValueOnce(refusal(undefined));
    expect((await sendPublish(store, T)).kind).toBe('error');
    post.mockResolvedValueOnce(pending());
    await sendPublish(store, T);
    expect(keyOf(1)).toBe(keyOf(0));
  });

  it('a role refusal shows the server\'s words', async () => {
    post.mockRejectedValueOnce(refusal(403, { code: 'forbidden', message: 'Needs operator' }));
    expect(await sendPublish(memory(), T)).toEqual({ kind: 'refused', message: 'Needs operator' });
  });

  it('works without browser storage', async () => {
    const off = { getItem: () => { throw new Error('off'); }, setItem: () => { throw new Error('off'); }, removeItem: () => { throw new Error('off'); } };
    post.mockResolvedValueOnce(pending());
    expect((await sendPublish(off, T)).kind).toBe('waiting');
  });
});

describe('what the panel says', () => {
  const html = (state: PublishState) => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(PublishStatus, { state })));

  it('waiting is never worded as done, and leads to the approval queue', () => {
    const out = html({ kind: 'waiting', requestId: 'cmd-1', requiredRole: 'admin', quorum: 2 });
    expect(out).toContain('Nothing has been published');
    expect(out).toContain('2 approvals from admin users other than you');
    expect(out).toContain('href="/operate/approvals"');
    expect(out).toContain('cmd-1');
  });

  it('a published version changes no gateway', () => {
    expect(html({ kind: 'published', version: '3' })).toMatch(/Version 3 is published\. Gateways keep the version/);
  });

  it('an unknown outcome asks to check first', () => {
    expect(html({ kind: 'unknown' })).toMatch(/may or may not have published.*Check the versions before/);
  });
});

describe('two IDs, one guardrail', () => {
  const draft = { template_id: T, name: 'Bank guard', guardrail_id: BEDROCK, guardrail_version: 'DRAFT' };

  it('labels both IDs and the missing version', () => {
    expect(optionLabel(draft)).toBe(`Bank guard (DRAFT, no version recorded) · template ${T} · Bedrock ${BEDROCK}`);
    expect(versionText({ ...draft, guardrail_version: '2' })).toBe('version 2');
    expect(versionText({ ...draft, guardrail_id: null })).toBe('not created in Bedrock yet');
  });

  it('recognises a Bedrock ID in a link and does not swap in the template', () => {
    expect(resolveSelection([draft], T).kind).toBe('template');
    expect(resolveSelection([draft], BEDROCK)).toEqual({ kind: 'bedrock_id', template: draft });
    expect(resolveSelection([draft], 'zzz')).toEqual({ kind: 'unknown', given: 'zzz' });
    expect(resolveSelection([{ ...draft, guardrail_id: null }], T).kind).toBe('not_created');
  });

  it('offers published READY numbers only, newest first', () => {
    const rows = ['DRAFT', '10', '9', '2'].map((version) => ({ version, status: version === '9' ? 'FAILED' : 'READY' }));
    expect(readyVersions(rows as Parameters<typeof readyVersions>[0]).map((v) => v.version)).toEqual(['10', '2']);
    expect(['1', '12'].every(isVersionNumber)).toBe(true);
    expect(['DRAFT', '0', '01', '1.0', '', null].some((v) => isVersionNumber(v))).toBe(false);
  });

  it('a Bedrock ID field refuses a template ID and DRAFT', () => {
    expect(bedrockReferenceProblem('', '')).toBeNull();
    expect(bedrockReferenceProblem(BEDROCK, '1')).toBeNull();
    expect(bedrockReferenceProblem(T, '1')).toMatch(/This is a template ID/);
    expect(bedrockReferenceProblem(BEDROCK, 'DRAFT')).toMatch(/DRAFT is not accepted/);
    expect(bedrockReferenceProblem(BEDROCK, '')).toMatch(/published version number/);
  });
});
