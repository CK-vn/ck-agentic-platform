/**
 * Agentic Coding pilot: human-authenticated reads and writes under /govern/coding.
 *
 * Tenant and owner are resolved by the server from the login. Nothing here sends either.
 * Item fields beyond the agreed minimum are PROPOSED and therefore optional.
 *
 * A body that does not have the agreed shape is an error, never an empty list: a distribution that
 * masks 403/404 as `index.html` with status 200 would otherwise read as "no devices".
 */
import client from './client';

const BASE = '/api/v1/govern/coding';

export type HarnessId = 'claude-code' | 'codex-cli' | 'kiro-cli';

export interface PilotDevice {
  device_id: string;
  device_name?: string;
  status?: string;
  enrolled_at?: string;
  expires_at?: string;
  last_seen_at?: string;
  harnesses?: { harness: string; version?: string }[];
  applied_policy_version?: string | number;
}

export interface PilotSession {
  session_id: string;
  device_id?: string;
  harness?: string;
  version?: string;
  state?: string;
  revoke_state?: string;
  policy_version?: string | number;
  model_route?: string;
  created_at?: string;
}

export interface PilotEvent {
  event_id?: string;
  type?: string;
  observed_at?: string;
  source?: string;
  request_id?: string;
  policy_version?: string | number;
  decision?: string;
  detail?: string;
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

  revokeSession: async (sessionId: string): Promise<{ state: string }> => {
    const { data } = await client.post(`${BASE}/sessions/${encodeURIComponent(sessionId)}/revoke`);
    const state = asObject(data, 'a revoke state').state;
    if (typeof state !== 'string') throw new UnexpectedResponseError('a revoke state');
    return { state };
  },
};
