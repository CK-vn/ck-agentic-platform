import { afterEach, describe, expect, it, vi } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import client from '../api/client';
import { codingPilotApi } from '../api/codingPilot';
import {
  describeFailure, policyMatch, revokeEvidence, sessionRevoke,
} from '../components/govern/coding-pilot/codingPilotModel';
import { DevicesView, SessionDetailView } from '../components/govern/coding-pilot/CodingPilotViews';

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

  it('passes the events cursor and encodes the session id', async () => {
    const get = vi.spyOn(client, 'get').mockReturnValue(answer({ items: [], next_cursor: null }));
    await expect(codingPilotApi.listEvents('a/b', 'n1')).resolves.toEqual({ items: [], next_cursor: undefined });
    expect(get).toHaveBeenCalledWith('/api/v1/govern/coding/sessions/a%2Fb/events', { params: { cursor: 'n1' } });
  });
});

describe('coding pilot rules', () => {
  it('confirms a revoke only on a literal confirmation', () => {
    expect(sessionRevoke({ session_id: 's', revoke_state: 'confirmed' }).state).toBe('confirmed');
    expect(sessionRevoke({ session_id: 's', state: 'revoked' }).state).toBe('unknown');
    expect(sessionRevoke({ session_id: 's', state: 'active' }, 'pending').state).toBe('pending');
    expect(sessionRevoke({ session_id: 's', revoke_state: 'failed' }, 'pending').state).toBe('failed');
    expect(sessionRevoke({ session_id: 's', state: 'active' }).state).toBe('none');
  });

  it('names gateway, unsupported and authorization failures apart', () => {
    const titles = [403, 404, 503].map(status => describeFailure({ status, message: 'm' }).title);
    expect(new Set(titles).size).toBe(3);
    expect(titles[2]).toContain('Gateway');
  });

  it('compares policy versions only when both are reported', () => {
    expect(policyMatch(2, '2')).toBe('matches');
    expect(policyMatch(2, 1)).toBe('differs');
    expect(policyMatch(2, undefined)).toBe('unreported');
  });

  it('counts a denial as revoke evidence only after a revoke record', () => {
    const denyAt = (hour: string) => ({ type: 'model_request', decision: 'deny', observed_at: `2026-12-25T${hour}:00:00Z` });
    const revoke = { type: 'revoke', observed_at: '2026-12-25T09:00:00Z' };
    const after = denyAt('10');
    expect(revokeEvidence([denyAt('08'), revoke, after])).toEqual([revoke, after]);
    expect(revokeEvidence([denyAt('08')])).toEqual([]);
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

  it('does not show a pending revoke as confirmed or as proven', () => {
    const html = renderToStaticMarkup(createElement(SessionDetailView, {
      session: { session_id: 's1', policy_version: 3, revoke_state: 'pending' },
      events: { status: 'ok', data: { items: [] }, readAt: '2026-12-25T00:00:00Z' },
      revoking: false, revokeFailure: null, onRevoke: noop, onMore: noop, moreFailure: null,
    }));
    expect(html).toContain('Revoke pending');
    expect(html).not.toContain('Revoke confirmed');
    expect(html).toContain('has not been observed');
  });

});
