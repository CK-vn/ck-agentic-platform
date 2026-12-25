/**
 * Secure T07: guardrail evaluation (Playground) and gateway runtime binding.
 *
 * `evaluate` is one standalone Bedrock ApplyGuardrail call. Its answer carries
 * `gateway_enforcement_proof: false` and the UI must say so: it shows what a guardrail version
 * does to a text, not that gateway inference is protected.
 *
 * A binding change is approval-gated (`guardrail:deploy`). 202 = waiting for approval, nothing
 * changed. After approval the same request with the same Idempotency-Key records the desired
 * binding in the registry; the gateway enforces it only after a redeploy.
 */
import client from './client';
import type { SourceResult } from './secure';
import type { GatedOutcome } from './guardrailTools';

export type EvaluationOutcome = 'allowed' | 'blocked' | 'anonymized' | 'error';

export interface GuardrailEvaluation {
  outcome: EvaluationOutcome;
  guardrail_id: string;
  version: string;
  direction: 'INPUT' | 'OUTPUT';
  is_test: boolean;
  binding_id: string | null;
  binding_revision: number | null;
  transformed_text: string | null;
  policies: { policy: string; name: string | null; action: 'BLOCKED' | 'ANONYMIZED' }[];
  error_code: string | null;
  evaluated_at: string;
  path: 'standalone_apply_guardrail';
  gateway_enforcement_proof: false;
  audit: 'recorded' | 'incomplete';
}

export interface EvaluateRequest {
  template_id: string;
  version: string;
  direction: 'INPUT' | 'OUTPUT';
  text: string;
  is_test: boolean;
  binding_id?: string;
}

export interface DesiredBinding {
  scope: 'global';
  guardrail_id: string;
  numeric_version: number;
  mode: 'enforce' | 'observe';
  revision: number;
}

export type EffectiveState = 'unbound' | 'unmanaged' | 'invalid' | 'pending' | 'rollout_pending' | 'rollout_failed' | 'configured';

export interface EffectiveBinding {
  state: EffectiveState;
  desired: DesiredBinding | null;
  runtime: { guardrail_id: string; version: string; revision: number; mode: string } | null;
  runtime_issues: string[];
  config_parameter_version: number | null;
  observed_revision: number | null;
  rollout_state: 'unknown' | 'in_sync' | 'pending';
  mode: 'enforce' | 'observe' | null;
  enforcement: 'unverified' | 'not_enforced';
  supported_paths: string[];
  streaming: 'buffered_full_scan' | 'not_applicable';
  template_parameters: Record<string, unknown> | null;
  /** What ECS actually runs, by digest. `unknown` when it could not be read: never a match. A tag alone is a mismatch. */
  runtime_image?: { image: 'matches' | 'mismatch' | 'unknown'; rollout: 'completed' | 'in_progress' | 'failed' | 'unknown'; image_digest: string | null } | null;
  /** Names the reviewed sources; it does not identify an image. */
  expected_image_tag?: string | null;
  expected_image_digest?: string | null;
  rollout_target_issue?: string | null;
}

export interface BindRequest {
  template_id: string;
  numeric_version: number;
  mode: 'enforce' | 'observe';
  scope: 'global';
}

function gated(status: number, data: Record<string, unknown>): GatedOutcome {
  if (status === 202) {
    return { kind: 'pending', approvalRequestId: String(data.approval_request_id),
      message: String(data.message ?? 'Waiting for approval. Nothing has been changed.'),
      requiredRole: data.required_role as string | undefined, quorum: data.quorum as number | undefined,
      expiresAt: data.expires_at as string | undefined };
  }
  return { kind: 'done', approvalRequestId: String(data.approval_request_id),
    result: (data.result ?? {}) as Record<string, unknown>, replayed: Boolean(data.replayed) };
}

export const secureGuardrailsApi = {
  evaluate: async (req: EvaluateRequest): Promise<GuardrailEvaluation> =>
    (await client.post('/api/v1/secure/guardrails/evaluate', req)).data,

  effectiveBinding: async (integrationId: string): Promise<SourceResult<EffectiveBinding>> =>
    (await client.get(`/api/v1/secure/integrations/${encodeURIComponent(integrationId)}/guardrail-binding`)).data,

  bind: async (integrationId: string, req: BindRequest, key: string): Promise<GatedOutcome> => {
    const r = await client.post(`/api/v1/secure/integrations/${encodeURIComponent(integrationId)}/guardrail-binding`, req,
      { headers: { 'Idempotency-Key': key } });
    return gated(r.status, r.data);
  },

  /** Apply the desired binding: an approval-gated redeploy of the gateway. No body: the server
   *  derives every parameter. Done means the pipeline STARTED, not that enforcement is proven. */
  rollout: async (integrationId: string, key: string): Promise<GatedOutcome> => {
    const r = await client.post(`/api/v1/secure/integrations/${encodeURIComponent(integrationId)}/guardrail-binding/rollout`, {},
      { headers: { 'Idempotency-Key': key } });
    return gated(r.status, r.data);
  },

  /** Legacy create, now `guardrail:register`: 202 pending, resubmit with the same key after approval. */
  create: async (body: Record<string, unknown>, key: string): Promise<GatedOutcome> => {
    const r = await client.post('/api/v1/guardrails', body, { headers: { 'Idempotency-Key': key } });
    return gated(r.status, r.data);
  },

  /** Publish the live DRAFT as the next number (`guardrail:update`): 202 pending. The approval runs it;
   *  the same key then answers with the stored result (`replayed`). `publishFlow` keeps the key. */
  publish: async (templateId: string, key: string): Promise<GatedOutcome> => {
    const r = await client.post(`/api/v1/guardrails/${encodeURIComponent(templateId)}/publish`, undefined, { headers: { 'Idempotency-Key': key } });
    return gated(r.status, r.data);
  },

  /** Legacy delete, now `guardrail:delete`: refused (409) while a gateway binds the guardrail. */
  remove: async (templateId: string, key: string): Promise<GatedOutcome> => {
    const r = await client.delete(`/api/v1/guardrails/${encodeURIComponent(templateId)}`, { headers: { 'Idempotency-Key': key } });
    return gated(r.status, r.data);
  },
};

/** Human text per outcome. An anonymization is not a block; an error is not an allow. */
export const OUTCOME_TEXT: Record<EvaluationOutcome, string> = {
  allowed: 'Allowed: no policy intervened.',
  blocked: 'Blocked: a policy blocked this text.',
  anonymized: 'Anonymized: sensitive content would be replaced and the rest forwarded.',
  error: 'Error: no verdict. A protected gateway refuses the request in this case.',
};

export const STATE_TEXT: Record<EffectiveState, string> = {
  unbound: 'No guardrail is bound to this gateway.',
  unmanaged: 'The gateway config declares a guardrail the registry did not ask for.',
  invalid: 'The gateway config is invalid for a mandatory guardrail; its startup check refuses to serve.',
  pending: 'The registry binding is not yet in the gateway config. Request a rollout to apply it.',
  rollout_pending: 'The gateway config matches; the running image or ECS rollout is not confirmed yet.',
  rollout_failed: 'The rollout failed or the gateway runs a different image; the previous task keeps serving.',
  configured: 'The gateway config, running image and rollout match the registry binding.',
};
