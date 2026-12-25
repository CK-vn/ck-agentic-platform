/**
 * Publishing a guardrail version: ask, wait for approval, then read the result.
 *
 * Approving the request in the queue already publishes. The server keeps one request per
 * Idempotency-Key, and sending the same key again answers with the state or the stored result of
 * that request (it runs the request only if it was approved and has not run). So the key is kept in
 * this browser until the server says how the request ended, or the user asks for a new one: an
 * approval can take hours, and a reload must not start a second request. What the browser remembers
 * is never evidence of what was published. The key is no secret and proves nothing about who sends
 * it; the server checks the signed-in user.
 */
import { newIdempotencyKey, toolErrorMessage } from '../../api/guardrailTools';
import { secureGuardrailsApi } from '../../api/secureGuardrails';
import { isVersionNumber } from './guardrailIdentity';

export type PublishState =
  | { kind: 'idle' }
  /** Remembered by this browser, not asked again since. The request may have ended meanwhile. */
  | { kind: 'sent'; requestId?: string }
  | { kind: 'waiting'; requestId?: string; requiredRole?: string; quorum?: number; expiresAt?: string }
  | { kind: 'published'; version: string }
  | { kind: 'refused'; message: string }
  | { kind: 'changed'; requestId?: string }
  | { kind: 'unknown'; requestId?: string }
  | { kind: 'error'; message: string; requestId?: string };

interface Saved { key: string; requestId?: string; unknown?: boolean }
type Store = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

const slot = (templateId: string) => `ck.guardrail.publish.${templateId}`;

function load(store: Store, templateId: string): Saved | null {
  try {
    const v = JSON.parse(store.getItem(slot(templateId)) ?? 'null') as Saved | null;
    return v && typeof v.key === 'string' ? v : null;
  } catch { return null; }
}
const save = (store: Store, templateId: string, v: Saved) => {
  try { store.setItem(slot(templateId), JSON.stringify(v)); } catch { /* storage is off: a reload then forgets the request */ }
};

/** What this browser remembers. It sends nothing: opening a page must never publish. */
export function savedPublish(store: Store, templateId: string): PublishState {
  const v = load(store, templateId);
  if (!v) return { kind: 'idle' };
  return { kind: v.unknown ? 'unknown' : 'sent', requestId: v.requestId };
}

/** Forget the request, so that the next one is a new one. After an unknown outcome only the user may decide that. */
export const forgetPublish = (store: Store, templateId: string) => { try { store.removeItem(slot(templateId)); } catch { /* same */ } };

const STATUS_TEXT: Record<string, string> = {
  denied: 'The request was denied. Nothing was published.',
  expired: 'The request expired before it was approved. Nothing was published.',
  cancelled: 'The request was cancelled. Nothing was published.',
  failed: 'The request was approved, but publishing failed. No version was published.',
};

/** Send the request, or ask about the one already sent. Only the server decides whether it may run. */
export async function sendPublish(store: Store, templateId: string): Promise<PublishState> {
  const known = load(store, templateId);
  const saved: Saved = known ?? { key: newIdempotencyKey() };
  save(store, templateId, saved); // before sending, so that a lost answer is retried with the same key
  try {
    const out = await secureGuardrailsApi.publish(templateId, saved.key);
    if (out.kind === 'pending') {
      if (out.expiresAt && Date.parse(out.expiresAt) < Date.now()) {
        forgetPublish(store, templateId);
        return { kind: 'refused', message: STATUS_TEXT.expired };
      }
      save(store, templateId, { key: saved.key, requestId: out.approvalRequestId });
      return { kind: 'waiting', requestId: out.approvalRequestId, requiredRole: out.requiredRole, quorum: out.quorum, expiresAt: out.expiresAt };
    }
    const version = String(out.result.guardrail_version ?? '');
    if (!isVersionNumber(version)) {
      const requestId = saved.requestId ?? out.approvalRequestId;
      save(store, templateId, { ...saved, requestId, unknown: true });
      return { kind: 'unknown', requestId };
    }
    forgetPublish(store, templateId);
    return { kind: 'published', version };
  } catch (e) {
    return failure(store, templateId, saved, known !== null, e);
  }
}

function failure(store: Store, templateId: string, saved: Saved, sentBefore: boolean, e: unknown): PublishState {
  const { status, detail } = e as { status?: number; detail?: unknown };
  const d = (detail && typeof detail === 'object' ? detail : {}) as Record<string, unknown>;
  const code = String(d.code ?? '');
  const requestId = (d.approval_request_id ?? d.intent_id ?? saved.requestId) as string | undefined;
  const execution = String(d.execution_state ?? 'none');
  if (['command_outcome_unknown', 'reconcile_required', 'already_claimed'].includes(code)
    || (code === 'intent_not_executable' && (execution === 'unknown' || execution === 'claimed'))) {
    save(store, templateId, { ...saved, requestId, unknown: true });
    return { kind: 'unknown', requestId };
  }
  const ended = code === 'expired' ? 'expired' : execution === 'failed' ? 'failed' : String(d.status);
  if (code === 'expired' || (code === 'intent_not_executable' && STATUS_TEXT[ended])) {
    forgetPublish(store, templateId);
    return { kind: 'refused', message: STATUS_TEXT[ended] };
  }
  if (['idempotency_conflict', 'revision_mismatch', 'policy_changed', 'requires_new_approval'].includes(code)) {
    save(store, templateId, { ...saved, requestId }); // kept until the user makes a new request
    return { kind: saved.unknown ? 'unknown' : 'changed', requestId }; // a conflict does not settle an unknown run
  }
  // A 4xx to a first request is its answer. Anything else may pass, or concerns a request that
  // the server may already hold, so the key is kept.
  if (!sentBefore && status !== undefined && status >= 400 && status < 500 && status !== 401 && status !== 408 && status !== 429 && code !== 'concurrent_update') {
    forgetPublish(store, templateId);
    return { kind: 'refused', message: toolErrorMessage(e) };
  }
  return { kind: 'error', message: toolErrorMessage(e), requestId };
}
