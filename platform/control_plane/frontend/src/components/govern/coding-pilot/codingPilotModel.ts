/** Pure rules for the Agentic Coding pilot views. */
import type { PilotEvent, PilotSession } from '../../../api/codingPilot';

export type Read<T> =
  | { status: 'loading' }
  | { status: 'ok'; data: T; readAt: string }
  | { status: 'error'; failure: Failure };

export interface Failure {
  title: string;
  message: string;
  code?: string;
}

const CODE_TEXT: Record<string, string> = {
  not_in_coding_pilot: 'Your account is not in the coding pilot.',
  coding_pilot_not_configured: 'The coding pilot is not configured on this deployment.',
  operator_role_required: 'This act needs the operator role.',
  different_approver_required: 'A different operator account than the session owner has to decide this request.',
  approval_not_available: 'This request is no longer open to a decision. It may have expired or been decided.',
  coding_session_inactive: 'The session is no longer active.',
  coding_policy_changed: 'The assigned policy changed after this session started.',
  mcp_not_enabled_by_policy: "MCP tools are not enabled by this session's policy.",
};

export function describeFailure(error: unknown): Failure {
  const e = error as { status?: number; message?: string; name?: string; detail?: { code?: unknown } };
  const code = typeof e?.detail?.code === 'string' ? e.detail.code : undefined;
  const message = code ? `${CODE_TEXT[code] ?? 'The server refused.'} (${code})` : e?.message || 'No detail was returned.';
  const title =
    e?.name === 'UnexpectedResponseError' ? 'Unexpected response (route missing or refused)'
    : e?.status === 403 ? 'Not permitted'
    : e?.status === 404 || e?.status === 501 ? 'Not available on this deployment'
    : e?.status === 409 ? 'Request refused'
    : e?.status === 502 || e?.status === 503 || e?.status === 504 ? 'Gateway or backing service failure'
    : e?.status ? `Request failed (HTTP ${e.status})`
    : 'Request did not complete';
  return { title, message, code };
}

export type RevokeState = 'none' | 'pending' | 'confirmed' | 'failed' | 'never_issued' | 'unknown';

/** Session states are the revoke states: there is no separate revoke field. */
export function revokeState(value: string | undefined): RevokeState {
  switch (value) {
    case undefined:
    case '':
    case 'active':
    case 'issuing':
      return 'none';
    case 'revoke_pending':
      return 'pending';
    case 'revoke_failed':
      return 'failed';
    case 'revoked':
      return 'confirmed';
    case 'issue_failed':
      return 'never_issued';
    default:
      return 'unknown';
  }
}

/**
 * The listed state, unless it has not caught up with what the revoke call just answered. `revoked`
 * is terminal, so it wins from either side.
 */
export function sessionRevoke(session: PilotSession, posted?: string): { state: RevokeState; raw?: string } {
  const listed = session.state;
  const stillOpen = revokeState(listed) === 'none';
  const raw = posted === 'revoked' || (posted && stillOpen) ? posted : listed;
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
  return events.filter(e => isRevoke(e) || (e.data?.decision === 'denied' && at(e) >= since));
}

/** What the usage read supports saying. None of these turns an unread figure into zero. */
export function usageNotice(state: string, reason?: string | null): { tone: 'info' | 'warn'; text: string } | null {
  const why = reason ? ` (${reason})` : '';
  switch (state) {
    case 'live':
      return null;
    case 'empty':
      return { tone: 'info', text: "The gateway recorded no requests for this session's key in the window read." };
    case 'partial':
      return { tone: 'warn', text: `Incomplete: the rows below are not all of this session's usage${why}.` };
    case 'stale':
      return { tone: 'warn', text: `Stale: these rows come from an earlier read${why}.` };
    case 'unavailable':
      return { tone: 'warn', text: `Usage could not be read, so it is unknown, not zero${why}.` };
    case 'not_configured':
      return reason === 'native_model_route'
        ? { tone: 'info', text: "Kiro sends model requests over its own native route, not through the gateway. No tokens or cost are measured here, which is not the same as zero usage. Only MCP tool calls are governed." }
        : { tone: 'warn', text: `No gateway usage source is bound to this session${why}.` };
    default:
      return { tone: 'warn', text: `Unrecognised usage state "${state}"${why}.` };
  }
}

/** A measured 0 is shown as 0; null or absent is not a number. */
export function measure(value: number | null | undefined, prefix = ''): string {
  return typeof value === 'number' && Number.isFinite(value) ? `${prefix}${value}` : 'Not reported';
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
