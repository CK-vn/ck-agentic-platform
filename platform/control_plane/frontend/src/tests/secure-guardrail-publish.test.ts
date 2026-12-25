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

import GuardrailPublishPanel, { PublishStatus } from '../components/guardrails/GuardrailPublishPanel';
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
/** After an approval in the queue the server answers with what it stored, all of it as text. */
const replayed = (version = '3') => ({ status: 200, data: {
  approval_request_id: 'cmd-1', result: { guardrail_id: BEDROCK, guardrail_version: version, audit: 'recorded' }, evaluation: null, replayed: true } });
const notExecutable = (status: string, execution_state: string) => refusal(409, { code: 'intent_not_executable', approval_request_id: 'cmd-1',
  status, execution_state, message: `approval request is ${status} with execution ${execution_state}` });
const conflict = () => refusal(409, { code: 'idempotency_conflict', message: 'idempotency key was already used for a different command or revision', intent_id: 'cmd-1' });
const refusal = (status: number | undefined, detail?: unknown) => Object.assign(new Error('refused'), { status, detail });
const keyOf = (call: number) => (post.mock.calls[call][2] as { headers: Record<string, string> }).headers['Idempotency-Key'];

beforeEach(() => post.mockReset());

describe('publish: ask, wait, resume', () => {
  it('sends nothing until it is asked to, whatever is saved', async () => {
    const store = memory();
    expect(savedPublish(store, T)).toEqual({ kind: 'idle' });
    post.mockResolvedValueOnce(pending());
    await sendPublish(store, T);
    expect(savedPublish(store, T)).toEqual({ kind: 'sent', requestId: 'cmd-1' }); // not "waiting": it may have ended
    expect(post).toHaveBeenCalledTimes(1);
  });

  it('a pending answer is not a published version; the same key brings the stored result after approval', async () => {
    const store = memory();
    post.mockResolvedValueOnce(pending());
    expect(await sendPublish(store, T)).toMatchObject({ kind: 'waiting', requestId: 'cmd-1', requiredRole: 'admin', quorum: 1 });
    post.mockResolvedValueOnce(pending());
    expect((await sendPublish(store, T)).kind).toBe('waiting');
    post.mockResolvedValueOnce(replayed('3'));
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

  it.each([['denied', 'none'], ['expired', 'none'], ['cancelled', 'none'], ['approved', 'failed']])('a request that ended %s/%s published nothing, and the next one is new', async (status, execution) => {
    const store = memory();
    post.mockResolvedValueOnce(pending());
    await sendPublish(store, T);
    post.mockRejectedValueOnce(notExecutable(status, execution));
    const out = await sendPublish(store, T);
    expect(out).toMatchObject({ kind: 'refused' });
    expect((out as { message: string }).message).toMatch(/Nothing was published|No version was published/);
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
    post.mockRejectedValueOnce(conflict());
    expect(await sendPublish(store, T)).toEqual({ kind: 'changed', requestId: 'cmd-1' });
    expect(savedPublish(store, T)).toEqual({ kind: 'sent', requestId: 'cmd-1' }); // forgotten only by the user's next request
  });

  it.each([
    ['the call', refusal(502, { code: 'command_outcome_unknown', approval_request_id: 'cmd-1', result: {}, message: 'm' })],
    ['a publish run by the approval', notExecutable('approved', 'unknown')],
    ['a run that never reported back', notExecutable('approved', 'claimed')],
    ['a run another call has started', refusal(409, { code: 'already_claimed', message: 'm' })],
  ])('an unknown outcome of %s stays unknown after a reload', async (_what, answer) => {
    const store = memory();
    post.mockResolvedValueOnce(pending());
    await sendPublish(store, T);
    post.mockRejectedValueOnce(answer);
    expect(await sendPublish(store, T)).toEqual({ kind: 'unknown', requestId: 'cmd-1' });
    expect(savedPublish(store, T)).toEqual({ kind: 'unknown', requestId: 'cmd-1' });
    forgetPublish(store, T);
    expect(savedPublish(store, T)).toEqual({ kind: 'idle' });
  });

  it('an unknown request keeps its key until the server knows how it ended', async () => {
    const store = memory();
    post.mockRejectedValueOnce(notExecutable('approved', 'unknown'));
    await sendPublish(store, T);
    for (const [answer, kind] of [[conflict(), 'unknown'], [refusal(403, { code: 'insufficient_role', message: 'm' }), 'error'],
      [refusal(503, { code: 'approval_store_unavailable', message: 'm' }), 'error'], [refusal(undefined), 'error']] as const) {
      post.mockRejectedValueOnce(answer);
      expect(await sendPublish(store, T)).toMatchObject({ kind, requestId: 'cmd-1' });
      expect(savedPublish(store, T)).toEqual({ kind: 'unknown', requestId: 'cmd-1' });
    }
    post.mockResolvedValueOnce(replayed('4')); // an administrator recorded what happened
    expect(await sendPublish(store, T)).toEqual({ kind: 'published', version: '4' });
    expect(new Set(post.mock.calls.map((_c, i) => keyOf(i))).size).toBe(1);
  });

  it('a refusal that does not end the request does not forget it', async () => {
    const store = memory();
    post.mockResolvedValueOnce(pending());
    await sendPublish(store, T);
    post.mockRejectedValueOnce(refusal(403, { code: 'insufficient_role', message: 'Needs operator' }));
    expect(await sendPublish(store, T)).toEqual({ kind: 'error', message: 'Needs operator', requestId: 'cmd-1' });
    expect(savedPublish(store, T)).toEqual({ kind: 'sent', requestId: 'cmd-1' });
  });

  it('a success without a version number is not reported as published', async () => {
    post.mockResolvedValueOnce(done('DRAFT'));
    expect((await sendPublish(memory(), T)).kind).toBe('unknown');
  });

  it('a lost answer is retried with the same key', async () => {
    const store = memory();
    post.mockRejectedValueOnce(refusal(undefined));
    expect((await sendPublish(store, T)).kind).toBe('error');
    expect(savedPublish(store, T)).toEqual({ kind: 'sent', requestId: undefined });
    post.mockResolvedValueOnce(replayed('1'));
    expect(await sendPublish(store, T)).toEqual({ kind: 'published', version: '1' });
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
    expect(out).toContain('has not published anything yet');
    expect(out).toContain('Approving it publishes the version');
    expect(out).toContain('2 approvals from admin users other than you');
    expect(out).toContain('href="/operate/approvals"');
    expect(out).toContain('cmd-1');
  });

  it('from memory alone it says neither that something was published nor that nothing was', () => {
    for (const requestId of ['cmd-1', undefined]) {
      const out = html({ kind: 'sent', requestId });
      expect(out).toContain('does not know what has happened');
      expect(out).not.toMatch(/nothing|not published|is published|Waiting for approval/i);
      expect(out.includes('cmd-1')).toBe(requestId !== undefined);
    }
  });

  it('opens on the remembered request, with a new one only as a separate choice when the outcome is unknown', () => {
    const panel = (saved: object) => {
      vi.stubGlobal('window', { localStorage: { getItem: () => JSON.stringify(saved) } });
      try {
        return renderToStaticMarkup(createElement(MemoryRouter, null,
          createElement(GuardrailPublishPanel, { templateId: T, hasVersion: false, onSettled: () => {} })));
      } finally { vi.unstubAllGlobals(); }
    };
    const sent = panel({ key: 'k', requestId: 'cmd-1' });
    expect(sent).toContain('data-publish-state="sent"');
    expect(sent).toContain('Check the request</button>');
    expect(sent).not.toContain('publish-anew');
    const unknown = panel({ key: 'k', requestId: 'cmd-1', unknown: true });
    expect(unknown).toContain('Check the request again</button>');
    expect(unknown).toContain('publish-anew');
    expect(post).not.toHaveBeenCalled();
  });

  it('a request that cannot run and one without a result keep their ID on the page', () => {
    expect(html({ kind: 'changed', requestId: 'cmd-1' })).toContain('cmd-1');
    expect(html({ kind: 'error', message: 'm', requestId: 'cmd-1' })).toMatch(/cmd-1.*may have arrived/);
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
