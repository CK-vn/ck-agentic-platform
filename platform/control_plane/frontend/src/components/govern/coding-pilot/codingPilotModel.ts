/** Pure rules for the Agentic Coding pilot views. */
import type { PilotEvent, PilotSession } from '../../../api/codingPilot';

export type Read<T> =
  | { status: 'loading' }
  | { status: 'ok'; data: T; readAt: string }
  | { status: 'error'; failure: Failure };

export interface Failure {
  title: string;
  message: string;
}

export function describeFailure(error: unknown): Failure {
  const e = error as { status?: number; message?: string; name?: string };
  const message = e?.message || 'No detail was returned.';
  const title =
    e?.name === 'UnexpectedResponseError' ? 'Unexpected response (route missing or refused)'
    : e?.status === 403 ? 'Not authorized for the coding pilot'
    : e?.status === 404 || e?.status === 501 ? 'Not available on this deployment'
    : e?.status === 502 || e?.status === 503 || e?.status === 504 ? 'Gateway or backing service failure'
    : e?.status ? `Request failed (HTTP ${e.status})`
    : 'Request did not complete';
  return { title, message };
}

export type RevokeState = 'none' | 'pending' | 'confirmed' | 'failed' | 'unknown';

/** Only a literal `confirmed` from the server is confirmed. */
export function revokeState(value: string | undefined): RevokeState {
  if (!value) return 'none';
  const v = value.toLowerCase();
  if (v === 'pending' || v === 'revoke_pending') return 'pending';
  if (v === 'confirmed' || v === 'revoke_confirmed') return 'confirmed';
  if (v === 'failed' || v === 'revoke_failed') return 'failed';
  return 'unknown';
}

/** `revoke_state` when the server sends it; otherwise a `state` that is itself about revocation. */
export function sessionRevoke(session: PilotSession, posted?: string): { state: RevokeState; raw?: string } {
  const fromState = session.state && /revok/i.test(session.state) ? session.state : undefined;
  const raw = session.revoke_state || fromState || posted;
  return { state: revokeState(raw), raw };
}

/**
 * Revoke records, plus denials observed at or after the first of them. An earlier denial was some
 * other control refusing a request and says nothing about this revoke.
 */
export function revokeEvidence(events: PilotEvent[]): PilotEvent[] {
  const isRevoke = (e: PilotEvent) => /revok/i.test(e.type ?? '');
  const at = (e: PilotEvent) => Date.parse(e.observed_at ?? '');
  const times = events.filter(isRevoke).map(at).filter(Number.isFinite);
  const since = times.length ? Math.min(...times) : Number.POSITIVE_INFINITY;
  return events.filter(e => isRevoke(e) || (/^den/i.test(e.decision ?? '') && at(e) >= since));
}

export function formatTime(value: string | undefined): string {
  if (!value) return 'Not reported';
  const t = new Date(value);
  return Number.isNaN(t.getTime()) ? value : t.toLocaleString();
}

export function reported(value: unknown): string {
  return typeof value === 'string' && value ? value
    : typeof value === 'number' ? String(value)
    : 'Not reported';
}

export type PolicyMatch = 'matches' | 'differs' | 'unreported';

export function policyMatch(session?: string | number, device?: string | number): PolicyMatch {
  if (session === undefined || session === null || device === undefined || device === null) return 'unreported';
  return String(session) === String(device) ? 'matches' : 'differs';
}
