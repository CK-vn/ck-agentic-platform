import { afterEach, describe, expect, it, vi } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import client from '../api/client';
import { codingPilotApi } from '../api/codingPilot';
import {
  describeFailure, measure, policyMatch, revokeEvidence, sessionRevoke, usageNotice,
} from '../components/govern/coding-pilot/codingPilotModel';
import { DevicesView } from '../components/govern/coding-pilot/CodingPilotViews';
import { RevokeView } from '../components/govern/coding-pilot/RevokePanel';
import { UsageView } from '../components/govern/coding-pilot/UsagePanel';
import { ApprovalsView } from '../components/govern/coding-pilot/ApprovalsPanel';
import { evidenceCoverage } from '../components/govern/coding-pilot/SessionEvidencePanel';

const answer = (data: unknown) => Promise.resolve({ data }) as never;
const noop = () => {};

afterEach(() => vi.restoreAllMocks());

describe('coding pilot API', () => {
  it('rejects an HTML 200 (masked 403/404) instead of reading it as empty', async () => {
    vi.spyOn(client, 'get').mockReturnValue(answer('<!doctype html>'));
    await expect(codingPilotApi.listDevices()).rejects.toThrow('items list');
  });

  it('rejects a revoke answer with no state', async () => {
    vi.spyOn(client, 'post').mockReturnValue(answer({}));
    await expect(codingPilotApi.revokeSession('s1')).rejects.toThrow('revoke state');
  });

  it('sends only the device name, never a tenant or owner', async () => {
    const post = vi.spyOn(client, 'post').mockReturnValue(answer({ code: 'c', expires_at: 't' }));
    await codingPilotApi.createEnrollment('laptop');
    expect(post).toHaveBeenCalledWith('/api/v1/govern/coding/enrollments', { device_name: 'laptop' });
  });

  it('sends an approval decision with nothing but the decision', async () => {
    const post = vi.spyOn(client, 'post').mockReturnValue(answer({ state: 'approved' }));
    await codingPilotApi.decideApproval('s1', 'abc', 'approve');
    expect(post).toHaveBeenCalledWith('/api/v1/govern/coding/sessions/s1/approvals/abc', { decision: 'approve' });
  });

  it('passes the events cursor and encodes the session id', async () => {
    const get = vi.spyOn(client, 'get').mockReturnValue(answer({ items: [], next_cursor: null }));
    await expect(codingPilotApi.listEvents('a/b', 'n1')).resolves.toEqual({ items: [], next_cursor: undefined });
    expect(get).toHaveBeenCalledWith('/api/v1/govern/coding/sessions/a%2Fb/events', { params: { cursor: 'n1' } });
  });
});

describe('coding pilot rules', () => {
  it('reads revocation from the session state', () => {
    const state = (s?: string, posted?: string) => sessionRevoke({ session_id: 's', state: s }, posted).state;
    expect(state('active')).toBe('none');
    expect(state('revoke_pending')).toBe('pending');
    expect(state('revoke_failed')).toBe('failed');
    expect(state('revoked', 'revoke_pending')).toBe('confirmed');
    expect(state('active', 'revoke_pending')).toBe('pending');
    expect(state('revoke_pending', 'revoked')).toBe('confirmed');
    expect(state('something_else')).toBe('unknown');
  });

  it('names gateway, unsupported and authorization failures apart', () => {
    const titles = [403, 404, 503].map(status => describeFailure({ status, message: 'm' }).title);
    expect(new Set(titles).size).toBe(3);
    expect(titles[2]).toContain('Gateway');
    expect(describeFailure({ status: 409, detail: { code: 'different_approver_required' } }).message)
      .toContain('different operator account');
  });

  it('compares policy versions only when both are reported', () => {
    expect(policyMatch(2, '2')).toBe('matches');
    expect(policyMatch(2, 1)).toBe('differs');
    expect(policyMatch(2, undefined)).toBe('unreported');
  });

  it('counts a denial as revoke evidence only after a revoke record', () => {
    const denyAt = (hour: string) => ({ type: 'mcp_tool_decision', data: { decision: 'denied' }, observed_at: `2026-12-25T${hour}:00:00Z` });
    const revoke = { type: 'revoke_result', data: { state: 'revoked' }, observed_at: '2026-12-25T09:00:00Z' };
    const after = denyAt('10');
    expect(revokeEvidence([denyAt('08'), revoke, after])).toEqual([revoke, after]);
    expect(revokeEvidence([denyAt('08')])).toEqual([]);
  });

  it('never turns unmeasured usage into zero', () => {
    expect(measure(0, '$')).toBe('$0');
    expect(measure(null, '$')).toBe('Not reported');
    expect(usageNotice('unavailable', 'gateway_unavailable')?.text).toContain('unknown, not zero');
    expect(usageNotice('not_configured', 'native_model_route')?.text).toContain('native route');
    expect(usageNotice('live')).toBeNull();
  });

  it('identifies incomplete evidence sources without inventing missing decisions', () => {
    expect(evidenceCoverage({ complete: false, coverage: {
      events: { state: 'complete' },
      gateway_usage: { state: 'partial', reason: 'page_limit' },
      gateway_decisions: { state: 'unknown', reason: 'decisions_not_observed' },
    } })).toEqual(['Model usage · page limit', 'Gateway decisions · decisions not observed']);
    expect(evidenceCoverage({ complete: false })).toEqual(['See the JSON for source details.']);
    expect(evidenceCoverage({ complete: true })).toEqual([]);
  });
});

describe('coding pilot views', () => {
  it('shows a failed read as a failure, not as no devices', () => {
    const html = renderToStaticMarkup(createElement(DevicesView, {
      read: { status: 'error', failure: describeFailure({ status: 503, message: 'gateway down' }) },
    }));
    expect(html).toContain('gateway down');
    expect(html).not.toContain('No devices are enrolled');
  });

  const revokeHtml = (state: string, roleLevel: number | null, model_route = 'gateway') =>
    renderToStaticMarkup(createElement(RevokeView, {
      session: { session_id: 's1', state, model_route }, events: [], roleLevel,
      busy: false, failure: null, onRevoke: noop,
    }));

  it('does not show a pending revoke as confirmed or as proven', () => {
    const html = revokeHtml('revoke_pending', 1);
    expect(html).toContain('Revoke pending');
    expect(html).not.toContain('Revoke confirmed');
    expect(html).toContain('has not been observed');
  });

  it('does not claim a gateway key was revoked for a native Kiro session', () => {
    const html = revokeHtml('revoked', 1, 'native');
    expect(html).toContain('native model access is not issued here');
    expect(html).not.toContain('gateway key as revoked');
  });

  it('disables revoke for a read-only or unknown caller and says why', () => {
    expect(revokeHtml('active', 0)).toMatch(/<button[^>]* disabled=""[^>]*>Revoke session/);
    expect(revokeHtml('active', 0)).toContain('needs the operator role');
    expect(revokeHtml('active', null)).toContain('could not be read');
    expect(revokeHtml('active', 1)).not.toMatch(/<button[^>]* disabled=""/);
  });

  const approvalsHtml = (roleLevel: number) => renderToStaticMarkup(createElement(ApprovalsView, {
    session: { session_id: 's1', state: 'active' },
    read: { status: 'ok', readAt: '2026-12-25T00:00:00Z', data: [{ id: 'a'.repeat(64), tool: 'draft_pr_preview', state: 'pending' }] },
    roleLevel, busy: null, failure: null, onDecide: noop,
  }));

  it('labels the synthetic tool and gates the decision on the operator role', () => {
    expect(approvalsHtml(1)).toContain('Synthetic pull request preview');
    expect(approvalsHtml(1)).not.toMatch(/<button[^>]* disabled=""/);
    expect(approvalsHtml(0).match(/<button[^>]* disabled=""/g)).toHaveLength(2);
  });

  it('shows Kiro usage as not measured rather than as an empty table', () => {
    const html = renderToStaticMarkup(createElement(UsageView, {
      read: { status: 'ok', readAt: '2026-12-25T00:00:00Z', data: { state: 'not_configured', reason: 'native_model_route', items: [] } },
      onMore: noop, moreFailure: null,
    }));
    expect(html).toContain('not the same as zero usage');
    expect(html).not.toContain('<table');
  });
});
