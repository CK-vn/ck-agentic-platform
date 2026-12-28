/**
 * Agentic Coding pilot: human-authenticated reads and writes under /govern/coding.
 *
 * Tenant and owner are resolved by the server from the login. Nothing here sends either.
 *
 * A body that does not have the agreed shape is an error, never an empty list: a distribution that
 * masks 403/404 as `index.html` with status 200 would otherwise read as "no devices".
 */
import client from './client';

const BASE = '/api/v1/govern/coding';

export type HarnessId = 'claude-code' | 'codex-cli' | 'kiro-cli' | 'kiro-ide';

export interface PilotDevice {
  device_id: string;
  device_name?: string;
  owner?: string;
  created_at?: string;
  expires_at?: string;
  last_seen_at?: string | null;
  token_revoked_at?: string | null;
  harnesses?: { harness: string; version?: string }[];
  applied_policy_version?: number | null;
}

export interface PilotSession {
  session_id: string;
  device_id?: string;
  owner?: string;
  harness?: string;
  version?: string;
  /** issuing | active | issue_failed | revoke_pending | revoked | revoke_failed */
  state?: string;
  policy_id?: string;
  policy_version?: number | null;
  /** `gateway`, or `native` for Kiro inference that does not pass through the gateway. */
  model_route?: string;
  created_at?: string;
  revoked_at?: string | null;
}

export interface PilotEvent {
  event_id?: string;
  type?: string;
  observed_at?: string;
  source?: string;
  request_id?: string;
  policy_version?: number;
  data?: {
    decision?: string;
    state?: string;
    reason?: string;
    model?: string;
    tool?: string;
    http_status?: number;
    pr_number?: number;
    pr_url?: string;
    commit_sha?: string;
  };
}

export interface PilotUsageRow {
  model?: string | null;
  attempt_id?: string | null;
  logical_request_id?: string | null;
  cost_usd?: number | null;
  input_tokens?: number | null;
  output_tokens?: number | null;
  total_tokens?: number | null;
  started_at?: string | null;
  ended_at?: string | null;
}

export interface PilotUsage {
  /** live | empty | partial | stale | unavailable | not_configured */
  state: string;
  reason?: string | null;
  items: PilotUsageRow[];
  next_cursor?: string;
  fetched_at?: string | null;
}

export interface PilotApproval {
  id: string;
  tool?: string;
  /** pending | approved | denied | consumed | expired */
  state?: string;
  expires_at_epoch?: number;
  review?: Record<string, string>;
}

export interface PilotPolicy {
  policy_id: string;
  display_name: string;
  version: number;
  harnesses: HarnessId[];
  models: string[];
  allowed_tools: string[];
  blocked_tools: string[];
  allowed_tier: 'read_only' | 'read_write' | 'full';
  mcp_enabled: boolean;
}

export interface KiroProfilePolicy {
  state: string;
  reason?: string;
  observed_at?: string;
  region?: string;
  enforcing_revision?: number;
  latest_revision?: number;
}

export interface Enrollment {
  code: string;
  expires_at: string;
}

export class UnexpectedResponseError extends Error {
  constructor(what: string) {
    super(`The server answered without ${what}.`);
    this.name = 'UnexpectedResponseError';
  }
}

type Body = Record<string, unknown>;

function asObject(data: unknown, what: string): Body {
  if (data && typeof data === 'object' && !Array.isArray(data)) return data as Body;
  throw new UnexpectedResponseError(what);
}

function asItems<T>(data: unknown, idField?: string): T[] {
  const items = asObject(data, 'an items list').items;
  if (!Array.isArray(items)) throw new UnexpectedResponseError('an items list');
  for (const item of items) {
    const row = asObject(item, 'item objects');
    if (idField && typeof row[idField] !== 'string') throw new UnexpectedResponseError(`${idField} on every item`);
  }
  return items as T[];
}

export const codingPilotApi = {
  listPolicies: async (): Promise<PilotPolicy[]> => {
    const { data } = await client.get(`${BASE}/policies`);
    return asItems<PilotPolicy>(data, 'policy_id');
  },

  publishPolicy: async (id: string, revision: number, policy: Omit<PilotPolicy, 'policy_id' | 'version'>): Promise<PilotPolicy> => {
    const { data } = await client.post(`${BASE}/policies/${encodeURIComponent(id)}/publish`, {
      ...policy, expected_version: revision,
    });
    const version = asObject(data, 'a published policy version').version;
    if (typeof version !== 'number') throw new UnexpectedResponseError('a published policy version');
    return { ...policy, policy_id: id, version };
  },

  createEnrollment: async (deviceName: string): Promise<Enrollment> => {
    const { data } = await client.post(`${BASE}/enrollments`, { device_name: deviceName });
    const body = asObject(data, 'an enrollment code');
    if (typeof body.code !== 'string' || typeof body.expires_at !== 'string') {
      throw new UnexpectedResponseError('an enrollment code and its expiry');
    }
    return { code: body.code, expires_at: body.expires_at };
  },

  listDevices: async (): Promise<PilotDevice[]> => {
    const { data } = await client.get(`${BASE}/devices`);
    return asItems<PilotDevice>(data, 'device_id');
  },

  revokeDevice: async (deviceId: string): Promise<{ pending: boolean }> => {
    const { data } = await client.post(`${BASE}/devices/${encodeURIComponent(deviceId)}/revoke`);
    const body = asObject(data, 'a device revocation result');
    if (body.state !== 'revoked') throw new UnexpectedResponseError('a confirmed device credential revoke');
    const sessions = asItems<{ state?: string }>({ items: body.sessions });
    return { pending: sessions.some(session => session.state !== 'revoked' && session.state !== 'issue_failed') };
  },

  listSessions: async (): Promise<PilotSession[]> => {
    const { data } = await client.get(`${BASE}/sessions`);
    return asItems<PilotSession>(data, 'session_id');
  },

  listEvents: async (sessionId: string, cursor?: string): Promise<{ items: PilotEvent[]; next_cursor?: string }> => {
    const url = `${BASE}/sessions/${encodeURIComponent(sessionId)}/events`;
    const { data } = await client.get(url, cursor ? { params: { cursor } } : undefined);
    const items = asItems<PilotEvent>(data);
    const next = (data as Body).next_cursor;
    return { items, next_cursor: typeof next === 'string' && next ? next : undefined };
  },

  getUsage: async (sessionId: string, cursor?: string): Promise<PilotUsage> => {
    const url = `${BASE}/sessions/${encodeURIComponent(sessionId)}/usage`;
    const { data } = await client.get(url, cursor ? { params: { cursor } } : undefined);
    const items = asItems<PilotUsageRow>(data);
    const body = data as Body;
    if (typeof body.state !== 'string') throw new UnexpectedResponseError('a usage state');
    return {
      state: body.state,
      reason: typeof body.reason === 'string' ? body.reason : null,
      items,
      next_cursor: typeof body.next_cursor === 'string' && body.next_cursor ? body.next_cursor : undefined,
      fetched_at: typeof body.fetched_at === 'string' ? body.fetched_at : null,
    };
  },

  listApprovals: async (sessionId: string): Promise<PilotApproval[]> => {
    const { data } = await client.get(`${BASE}/sessions/${encodeURIComponent(sessionId)}/approvals`);
    return asItems<PilotApproval>(data, 'id');
  },

  getKiroPolicy: async (sessionId: string): Promise<KiroProfilePolicy> => {
    const { data } = await client.get(`${BASE}/sessions/${encodeURIComponent(sessionId)}/kiro-policy`);
    const body = asObject(data, 'a Kiro profile policy state');
    if (typeof body.state !== 'string') throw new UnexpectedResponseError('a Kiro profile policy state');
    return {
      state: body.state,
      reason: typeof body.reason === 'string' ? body.reason : undefined,
      observed_at: typeof body.observed_at === 'string' ? body.observed_at : undefined,
      region: typeof body.region === 'string' ? body.region : undefined,
      enforcing_revision: typeof body.enforcing_revision === 'number' ? body.enforcing_revision : undefined,
    };
  },

  getEvidence: async (sessionId: string): Promise<Body> => {
    const { data } = await client.get(`${BASE}/sessions/${encodeURIComponent(sessionId)}/evidence`);
    const body = asObject(data, 'a session evidence export');
    if (!Array.isArray(body.events) || typeof body.complete !== 'boolean') {
      throw new UnexpectedResponseError('an evidence export with a completeness flag');
    }
    return body;
  },

  decideApproval: async (sessionId: string, approvalId: string, decision: 'approve' | 'deny'): Promise<{ state: string }> => {
    const { data } = await client.post(
      `${BASE}/sessions/${encodeURIComponent(sessionId)}/approvals/${encodeURIComponent(approvalId)}`,
      { decision },
    );
    const state = asObject(data, 'an approval state').state;
    if (typeof state !== 'string') throw new UnexpectedResponseError('an approval state');
    return { state };
  },

  revokeSession: async (sessionId: string): Promise<{ state: string }> => {
    const { data } = await client.post(`${BASE}/sessions/${encodeURIComponent(sessionId)}/revoke`);
    const state = asObject(data, 'a revoke state').state;
    if (typeof state !== 'string') throw new UnexpectedResponseError('a revoke state');
    return { state };
  },
};
