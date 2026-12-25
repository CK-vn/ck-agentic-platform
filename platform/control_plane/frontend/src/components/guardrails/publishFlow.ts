/**
 * Publishing a guardrail version: ask, wait for approval, then run it once.
 *
 * The server keeps one request per Idempotency-Key. Sending the same key again shows the state of
 * that request and, once it is approved, publishes. So the key is kept in this browser until the
 * request is over: an approval can take hours, and a reload must not start a second request. The
 * key is no secret and proves nothing about who sends it; the server checks the signed-in user.
 */
import { newIdempotencyKey, toolErrorMessage } from '../../api/guardrailTools';
import { secureGuardrailsApi } from '../../api/secureGuardrails';
import { isVersionNumber } from './guardrailIdentity';

export type PublishState =
  | { kind: 'idle' }
  | { kind: 'waiting'; requestId?: string; requiredRole?: string; quorum?: number; expiresAt?: string }
  | { kind: 'published'; version: string }
  | { kind: 'refused'; message: string }
  | { kind: 'changed' }
  | { kind: 'unknown'; requestId?: string }
  | { kind: 'error'; message: string };

interface Saved { key: string; requestId?: string; expiresAt?: string; unknown?: boolean }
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
  if (!v?.requestId) return { kind: 'idle' };
  return v.unknown ? { kind: 'unknown', requestId: v.requestId } : { kind: 'waiting', requestId: v.requestId, expiresAt: v.expiresAt };
}

/** Forget the request, so that the next one is a new one. */
export const forgetPublish = (store: Store, templateId: string) => { try { store.removeItem(slot(templateId)); } catch { /* same */ } };

const STATUS_TEXT: Record<string, string> = {
  denied: 'The request was denied. Nothing was published.',
  expired: 'The request expired before it was approved. Nothing was published.',
  cancelled: 'The request was cancelled. Nothing was published.',
};

/** Send the request, or send the same one again. Only the server decides whether it may run. */
export async function sendPublish(store: Store, templateId: string): Promise<PublishState> {
  const saved: Saved = load(store, templateId) ?? { key: newIdempotencyKey() };
  save(store, templateId, saved); // before sending, so that a lost answer is retried with the same key
  try {
    const out = await secureGuardrailsApi.publish(templateId, saved.key);
    if (out.kind === 'pending') {
      if (out.expiresAt && Date.parse(out.expiresAt) < Date.now()) {
        forgetPublish(store, templateId);
        return { kind: 'refused', message: STATUS_TEXT.expired };
      }
      save(store, templateId, { key: saved.key, requestId: out.approvalRequestId, expiresAt: out.expiresAt });
      return { kind: 'waiting', requestId: out.approvalRequestId, requiredRole: out.requiredRole, quorum: out.quorum, expiresAt: out.expiresAt };
    }
    const version = String(out.result.guardrail_version ?? '');
    if (!isVersionNumber(version)) {
      save(store, templateId, { ...saved, requestId: out.approvalRequestId, unknown: true });
      return { kind: 'unknown', requestId: out.approvalRequestId };
    }
    forgetPublish(store, templateId);
    return { kind: 'published', version };
  } catch (e) {
    return failure(store, templateId, saved, e);
  }
}

function failure(store: Store, templateId: string, saved: Saved, e: unknown): PublishState {
  const { status, detail } = e as { status?: number; detail?: unknown };
  const d = (detail && typeof detail === 'object' ? detail : {}) as Record<string, unknown>;
  const code = String(d.code ?? '');
  const requestId = (d.approval_request_id ?? d.intent_id ?? saved.requestId) as string | undefined;
  const execution = String(d.execution_state ?? 'none');
  if (code === 'command_outcome_unknown' || code === 'reconcile_required'
    || (code === 'intent_not_executable' && (execution === 'unknown' || execution === 'claimed'))) {
    save(store, templateId, { ...saved, requestId: requestId ?? 'unknown', unknown: true });
    return { kind: 'unknown', requestId };
  }
  if (['idempotency_conflict', 'revision_mismatch', 'policy_changed', 'requires_new_approval'].includes(code)) {
    forgetPublish(store, templateId);
    return { kind: 'changed' };
  }
  if (code === 'intent_not_executable' || code === 'expired') {
    forgetPublish(store, templateId);
    return { kind: 'refused', message: STATUS_TEXT[code === 'expired' ? 'expired' : String(d.status)] ?? toolErrorMessage(e) };
  }
  // A 4xx is an answer: this request cannot go ahead. Anything else may pass, so the key is kept.
  if (status !== undefined && status >= 400 && status < 500 && status !== 401 && status !== 408 && status !== 429 && code !== 'concurrent_update') {
    forgetPublish(store, templateId);
    return { kind: 'refused', message: toolErrorMessage(e) };
  }
  return { kind: 'error', message: toolErrorMessage(e) };
}
