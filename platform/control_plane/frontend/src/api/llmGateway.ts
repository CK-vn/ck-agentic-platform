import axios, { type AxiosInstance } from 'axios';
import type { SourceResult, SourceState } from './secure';

const API_URL = import.meta.env.VITE_API_URL || '';
const API_BASE = `${API_URL}/api/v1/llm-gateway`;

function withAuth(instance: AxiosInstance): AxiosInstance {
  instance.interceptors.request.use((config) => {
    const token = localStorage.getItem('auth_token');
    if (token) config.headers.Authorization = `Bearer ${token}`;
    const devUserEmail = localStorage.getItem('dev_user_email');
    if (devUserEmail) config.headers['x-user-email'] = devUserEmail;
    return config;
  });
  return instance;
}

const client = withAuth(axios.create({
  // axios has NO default timeout, so without this a hung socket never rejects and
  // every .catch/honest-degrade branch downstream is unreachable - a page sits on a
  // skeleton forever rather than showing its error state. 60s matches api/client.ts;
  // several Govern reads legitimately take tens of seconds, so a tighter value would
  // turn real slow reads into false failures.
  timeout: 60_000,
  baseURL: API_BASE, headers: { 'Content-Type': 'application/json' },
}));

const secureClient = withAuth(axios.create({
  timeout: 60_000,
  baseURL: `${API_URL}/api/v1/secure`, headers: { 'Content-Type': 'application/json' },
}));

export interface GatewayInstance {
  id: string;
  name: string;
  endpoint: string;
  admin_ui_url: string;
  status: string;
  region: string;
  environment: string;
  enabled_models: string[];
  attached_guardrail_id?: string | null;
  langfuse_attached: boolean;
  deployed_at?: string | null;
  config_parameter_name?: string | null;
  cluster_name?: string | null;
  service_name?: string | null;
  audit_log_group?: string | null;
}

export interface DeployRequest {
  project_name: string;
  aws_region?: string;
  environment?: string;
  master_key: string;
  enabled_models?: string[];
  attach_guardrail_id?: string;
  attach_guardrail_version?: string;
  langfuse_host?: string;
  existing_vpc_id?: string;
  cognito_user_pool_id?: string;
  litellm_version?: string;
}

export interface VirtualKeyCreate {
  name: string;
  team_id?: string;
  models?: string[];
  max_budget?: number;
  budget_duration?: string;
  tpm_limit?: number;
  rpm_limit?: number;
  metadata?: Record<string, unknown>;
}

export interface SpendBucket {
  api_key?: string;
  key_alias?: string;
  model?: string;
  spend: number;
}

export interface SpendReport {
  days: number;
  total_usd: number;
  by_key: SpendBucket[];
  by_model: SpendBucket[];
}

export interface AuditRow {
  request_id: string;
  timestamp: string;
  model: string;
  api_key: string;
  key_alias: string;
  status: string;
  tokens: { prompt: number; completion: number; total: number };
  spend_usd: number;
  end_user: string;
  team_id: string;
  cache_hit: boolean;
  duration_ms?: number;
  // CloudWatch rows come as flat key-value
  '@timestamp'?: string;
  '@message'?: string;
}

export interface AuditResponse {
  source: 'cloudwatch' | 'litellm_api' | 'none';
  log_group: string | null;
  rows: AuditRow[];
}

export const llmGatewayApi = {
  health: async () => (await client.get('/health')).data as { deployed: boolean; status: string; endpoint?: string },
  listInstances: async () => (await client.get<GatewayInstance[]>('/instances')).data,
  getInstance: async (id: string) => (await client.get<GatewayInstance>(`/instances/${id}`)).data,
  deploy: async (req: DeployRequest) => (await client.post('/deploy', req)).data,
  getConfig: async (id: string) =>
    (await client.get<{ config_yaml: string; version: number }>(`/${id}/config`)).data,
  updateConfig: async (id: string, configYaml: string) =>
    (await client.put(`/${id}/config`, { config_yaml: configYaml })).data,
  listModels: async (id: string) => (await client.get(`/${id}/models`)).data as Array<{ id: string }>,
  listVirtualKeys: async (id: string) => (await client.get(`/${id}/virtual-keys`)).data as Array<Record<string, unknown>>,
  createVirtualKey: async (id: string, req: VirtualKeyCreate) =>
    (await client.post(`/${id}/virtual-keys`, req)).data,
  getSpend: async (id: string, days = 30) => (await client.get<SpendReport>(`/${id}/spend`, { params: { days } })).data,
  getAudit: async (id: string, hours = 24, limit = 100) =>
    (await client.get(`/${id}/audit`, { params: { hours, limit } })).data as AuditResponse,
  playground: async (id: string, req: { model: string; messages: Array<{ role: string; content: string }>; max_tokens?: number; virtual_key?: string }) =>
    (await client.post(`/${id}/playground`, req)).data,
};

// ---------------------------------------------------------------------------
// Registry-bound gateway API (`/llm-gateway/integrations/{id}/...`). Reads are
// SourceResult; a failed read is `unavailable`, never an empty list or $0.
// ---------------------------------------------------------------------------

export type CapabilityState =
  | 'available' | 'not_configured' | 'permission_denied' | 'version_mismatch'
  | 'scope_mismatch' | 'unsupported' | 'unavailable' | 'unverified';

/** Sanitized registry binding (`PublicIntegration`): no ARNs, no secret references. */
export interface PublicIntegration {
  id: string;
  gateway_id: string;
  gateway_endpoint: string;
  region: string;
  langfuse_configured: boolean;
  langfuse_endpoint?: string | null;
  langfuse_project_id?: string | null;
  capabilities: Record<string, CapabilityState>;
  verified_at?: string | null;
  desired_revision?: number | null;
  observed_revision?: number | null;
  rollout_state: string;
  binding_version: number;
}

export type KeyState = 'active' | 'expired' | 'blocked' | 'revoked';

export interface KeyView {
  key_id?: string | null;
  alias?: string | null;
  display_suffix?: string | null;
  state: KeyState;
  models: string[];
  max_budget?: number | null;
  budget_duration?: string | null;
  spend?: number | null;
  rpm_limit?: number | null;
  tpm_limit?: number | null;
  expires_at?: string | null;
  created_at?: string | null;
  owner?: string | null;
  ck_managed: boolean;
}

/** Every bound is mandatory; the server refuses anything else (team, metadata, guardrails...). */
export interface KeyCreate {
  alias: string;
  models: string[];
  max_budget: number;
  budget_duration: '1d' | '7d' | '30d';
  duration: '1h' | '1d' | '7d' | '30d' | '90d';
  rpm_limit: number;
  tpm_limit: number;
}

/** Canary-sized defaults. Every bound is required by the server; none is unlimited. */
export const DEFAULT_KEY: KeyCreate = {
  alias: '', models: [], max_budget: 1, budget_duration: '7d', duration: '7d', rpm_limit: 10, tpm_limit: 20000,
};

/** Client-side check mirroring the server bounds, so an invalid request is never sent. */
export function keyCreateErrors(k: KeyCreate): string[] {
  const out: string[] = [];
  if (!/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/.test(k.alias)) out.push('Name: 1-64 letters, digits, space, . _ -');
  if (k.models.length === 0) out.push('Choose at least one model');
  if (!(k.max_budget > 0 && k.max_budget <= 1000)) out.push('Budget must be between $0 and $1000');
  if (!(Number.isInteger(k.rpm_limit) && k.rpm_limit >= 1 && k.rpm_limit <= 10000)) out.push('RPM must be 1-10000');
  if (!(Number.isInteger(k.tpm_limit) && k.tpm_limit >= 1 && k.tpm_limit <= 10_000_000)) out.push('TPM must be 1-10,000,000');
  return out;
}

export const GATEWAY_TABS = ['overview', 'models', 'keys', 'spend', 'config', 'playground'] as const;
export type GatewayTab = (typeof GATEWAY_TABS)[number];

/** `/secure/llm-gateway/keys` -> 'keys'; anything unknown -> 'overview'. */
export function tabFromPath(pathname: string): GatewayTab {
  const last = pathname.replace(/\/+$/, '').split('/').pop() as GatewayTab;
  return (GATEWAY_TABS as readonly string[]).includes(last) ? last : 'overview';
}

export interface ModelStatus {
  model: string;
  configured: boolean;
  served: boolean | null;
  bedrock_model_id?: string | null;
  access: 'available' | 'permission_denied' | 'unsupported' | 'unverified';
  access_reason?: string | null;
  state: 'available' | 'configured' | 'permission_denied' | 'unverified';
}

export interface UsageTotals {
  logical_requests: number;
  attempts: number;
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  cost_usd: number;
  records_missing_tokens: number;
  records_missing_cost: number;
}

export interface UsageSummary {
  production: UsageTotals;
  test: UsageTotals;
  by_model: Array<{ model: string; attempts: number; total_tokens: number; cost_usd: number }>;
  trace_coverage: { state: SourceState; attempts_traced?: number | null; attempts_untraced?: number | null };
  duplicates_collapsed: number;
  unkeyed_records: number;
}

export interface TelemetryReadback {
  parameter_version?: number | null;
  callbacks: string[];
  langfuse_otel: boolean;
  legacy_langfuse_callback: boolean;
  message_logging_off: boolean;
  dynamic_callback_disabling_off: boolean;
  configured_models: string[];
  guardrails: string[];
  issues: string[];
  compliant: boolean;
  desired_revision?: number | null;
  observed_revision?: number | null;
  rollout_state: 'unknown' | 'in_sync' | 'pending';
  langfuse_project_id?: string | null;
  tracing: 'unverified';
}

/** 202 from the approval gate: nothing was issued or changed. */
export interface KeyCommandPending {
  status: 'pending_approval' | 'awaiting_write_only_inputs';
  approval_request_id: string;
  required_role: string;
  quorum: number;
  expires_at: string;
  policy_name: string;
  write_only_fields: string[];
  idempotency_key: string | null;
  message: string;
}

export interface KeyCommandDone {
  status: string;
  key_id?: string;
  key_view?: KeyView;
  /** Present exactly once, on the response that issued the key. Never stored. */
  key?: string;
  show_once?: boolean;
  old_key_revoked?: boolean;
}

export type KeyCommandOutcome = { kind: 'pending'; pending: KeyCommandPending } | { kind: 'done'; result: KeyCommandDone };

export function keyOutcome(response: { status: number; data: unknown }): KeyCommandOutcome {
  return response.status === 202
    ? { kind: 'pending', pending: response.data as KeyCommandPending }
    : { kind: 'done', result: response.data as KeyCommandDone };
}

const enc = encodeURIComponent;
const idem = (key: string) => ({ headers: { 'Idempotency-Key': key } });

export const secureGatewayApi = {
  listIntegrations: async () => (await secureClient.get<SourceResult<PublicIntegration[]>>('/integrations')).data,
  listKeys: async (id: string) => (await client.get<SourceResult<KeyView[]>>(`/integrations/${enc(id)}/virtual-keys`)).data,
  listModels: async (id: string) => (await client.get<SourceResult<ModelStatus[]>>(`/integrations/${enc(id)}/models`)).data,
  usage: async (id: string, days = 7) =>
    (await client.get<SourceResult<UsageSummary>>(`/integrations/${enc(id)}/usage`, { params: { days } })).data,
  telemetry: async (id: string) => (await client.get<SourceResult<TelemetryReadback>>(`/integrations/${enc(id)}/telemetry`)).data,
  createKey: async (id: string, body: KeyCreate, key: string) =>
    keyOutcome(await client.post(`/integrations/${enc(id)}/virtual-keys`, body, idem(key))),
  revokeKey: async (id: string, keyId: string, key: string) =>
    keyOutcome(await client.delete(`/integrations/${enc(id)}/virtual-keys/${enc(keyId)}`, idem(key))),
  rotateKey: async (id: string, keyId: string, key: string) =>
    keyOutcome(await client.post(`/integrations/${enc(id)}/virtual-keys/${enc(keyId)}/rotate`, null, idem(key))),
  playground: async (id: string, req: { model: string; messages: Array<{ role: string; content: string }>; max_tokens?: number; virtual_key: string }, signal?: AbortSignal) =>
    (await client.post(`/integrations/${enc(id)}/playground`, req, { signal })).data,
};
