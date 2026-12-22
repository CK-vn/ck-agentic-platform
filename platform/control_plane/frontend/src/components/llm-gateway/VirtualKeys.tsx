import { useCallback, useEffect, useRef, useState } from 'react';
import {
  DEFAULT_KEY, keyCreateErrors, secureGatewayApi, type KeyCommandOutcome, type KeyCommandPending, type KeyCreate, type KeyView, type ModelStatus,
  type PublicIntegration,
} from '../../api/llmGateway';
import { deployErrorMessage, submissionKey, type SubmissionKey } from '../../api/client';
import { isMeasured, unavailableResult, type SourceResult } from '../../api/secure';
import { SourceState } from '../secure/SourceState';

const STATE_TONE: Record<KeyView['state'], string> = {
  active: 'bg-emerald-100 text-emerald-700', expired: 'bg-slate-200 text-slate-600',
  blocked: 'bg-amber-100 text-amber-800', revoked: 'bg-slate-200 text-slate-600',
};

export default function VirtualKeys({ integration, canWrite }: { integration: PublicIntegration; canWrite: boolean }) {
  const [keys, setKeys] = useState<SourceResult<KeyView[]> | null>(null);
  const [models, setModels] = useState<ModelStatus[]>([]);
  const [draft, setDraft] = useState<KeyCreate>(DEFAULT_KEY);
  const [showCreate, setShowCreate] = useState(false);
  // The plaintext key lives only in this component's memory: never storage, never a URL,
  // and it is dropped on dismiss, on gateway switch (remount) and on unmount (a reload loses it).
  const [issued, setIssued] = useState<{ alias: string; key: string } | null>(null);
  const [pending, setPending] = useState<KeyCommandPending | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const last = useRef<SubmissionKey | null>(null);
  const id = integration.id;

  // The parent remounts this tab per gateway (key={integration id}), so no state, issued
  // key or pending command can carry over from another binding.
  const reload = useCallback(() => secureGatewayApi.listKeys(id).then(setKeys,
    () => setKeys(unavailableResult('litellm', integration.region, 'request_failed'))), [id, integration.region]);

  useEffect(() => {
    void reload();
    secureGatewayApi.listModels(id)
      .then((r) => setModels(isMeasured(r) ? r.data.filter((m) => m.state === 'available') : []))
      .catch(() => setModels([]));
  }, [id, reload]);

  const handle = (outcome: KeyCommandOutcome, alias: string) => {
    if (outcome.kind === 'pending') { setPending(outcome.pending); return; }
    last.current = null;
    if (outcome.result.key) setIssued({ alias, key: outcome.result.key });
    void reload();
  };

  const run = async (body: unknown, call: (key: string) => Promise<KeyCommandOutcome>, alias: string) => {
    setError(null); setBusy(true);
    try {
      // Same Idempotency-Key for a retry of the same command (a lost response replays,
      // never mints twice), and the same key again to collect an approved key.
      const sk = submissionKey(last.current, body);
      last.current = sk;
      handle(await call(sk.key), alias);
    } catch (e) {
      setError(deployErrorMessage(e, 'Key command failed'));
    } finally {
      setBusy(false);
    }
  };

  const create = () => {
    const errs = keyCreateErrors(draft);
    if (errs.length) { setError(errs.join('. ')); return; }
    void run({ op: 'create', id, draft }, (k) => secureGatewayApi.createKey(id, draft, k), draft.alias);
  };

  const toggleModel = (m: string) =>
    setDraft((d) => ({ ...d, models: d.models.includes(m) ? d.models.filter((x) => x !== m) : [...d.models, m] }));

  return (
    <div className="space-y-4" data-testid="virtual-keys">
      {issued && (
        <div role="status" className="rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-sm">
          <div className="font-semibold text-emerald-900">Key "{issued.alias}" issued. It is shown once.</div>
          <p className="text-xs text-emerald-800 mt-1">Store it now. CK does not keep it, and reloading this page loses it.</p>
          <code className="block mt-2 break-all rounded bg-white px-2 py-1 font-mono text-xs">{issued.key}</code>
          <button type="button" className="mt-2 text-xs font-medium text-emerald-800" onClick={() => setIssued(null)}>I have stored it</button>
        </div>
      )}
      {pending && (
        <div role="status" className="rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900">
          <div className="font-semibold">Waiting for approval. No key was issued or changed.</div>
          <p className="text-xs mt-1">
            {pending.quorum} approval{pending.quorum === 1 ? '' : 's'} from {pending.required_role} required
            {pending.policy_name ? ` (policy ${pending.policy_name})` : ''}. Request {pending.approval_request_id}.
          </p>
          {pending.write_only_fields.length > 0 && (
            <p className="text-xs mt-1">After approval, submit the same request again from this page to receive the key.</p>
          )}
        </div>
      )}
      {error && <p className="text-xs text-red-600">{error}</p>}

      {canWrite && (
        <div className="card">
          {!showCreate ? (
            <button type="button" onClick={() => setShowCreate(true)} className="px-4 py-2 bg-slate-800 text-white text-sm rounded-lg">
              Create bounded key
            </button>
          ) : (
            <div className="space-y-3 max-w-xl">
              <input value={draft.alias} onChange={(e) => setDraft({ ...draft, alias: e.target.value })}
                placeholder="Key name" className="w-full px-3 py-2 border border-slate-200 rounded-lg text-sm" />
              <div>
                <div className="text-xs font-medium text-slate-600 mb-1">Allowed models (available on this gateway)</div>
                {models.length === 0 && <p className="text-xs text-slate-500">No model is verified available, so no key can be bounded yet.</p>}
                <div className="flex flex-wrap gap-1.5">
                  {models.map((m) => (
                    <button key={m.model} type="button" onClick={() => toggleModel(m.model)}
                      className={`px-2.5 py-1 rounded-full text-[11px] font-mono border ${draft.models.includes(m.model) ? 'bg-rose-50 text-rose-700 border-rose-200' : 'bg-white text-slate-500 border-slate-200'}`}>
                      {m.model}
                    </button>
                  ))}
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <label>Budget USD<input type="number" min={0.01} max={1000} step={0.01} value={draft.max_budget}
                  onChange={(e) => setDraft({ ...draft, max_budget: Number(e.target.value) })} className="w-full px-2 py-1 border rounded" /></label>
                <label>Budget resets<select value={draft.budget_duration}
                  onChange={(e) => setDraft({ ...draft, budget_duration: e.target.value as KeyCreate['budget_duration'] })} className="w-full px-2 py-1 border rounded">
                  <option value="1d">daily</option><option value="7d">weekly</option><option value="30d">monthly</option></select></label>
                <label>Expires after<select value={draft.duration}
                  onChange={(e) => setDraft({ ...draft, duration: e.target.value as KeyCreate['duration'] })} className="w-full px-2 py-1 border rounded">
                  <option value="1h">1 hour</option><option value="1d">1 day</option><option value="7d">7 days</option>
                  <option value="30d">30 days</option><option value="90d">90 days</option></select></label>
                <label>RPM<input type="number" min={1} value={draft.rpm_limit}
                  onChange={(e) => setDraft({ ...draft, rpm_limit: Number(e.target.value) })} className="w-full px-2 py-1 border rounded" /></label>
                <label>TPM<input type="number" min={1} value={draft.tpm_limit}
                  onChange={(e) => setDraft({ ...draft, tpm_limit: Number(e.target.value) })} className="w-full px-2 py-1 border rounded" /></label>
              </div>
              <div className="flex gap-2">
                <button type="button" disabled={busy} onClick={create} className="px-4 py-2 bg-rose-600 disabled:opacity-50 text-white text-sm rounded-lg">
                  {busy ? 'Submitting…' : 'Create key'}
                </button>
                <button type="button" onClick={() => { setShowCreate(false); last.current = null; }} className="px-3 py-2 text-sm text-slate-600">Cancel</button>
              </div>
            </div>
          )}
        </div>
      )}

      {keys === null ? <p className="text-sm text-slate-500">Loading keys…</p> : (
        <SourceState title="Virtual keys" state={keys.state} source={keys.source}>
          {isMeasured(keys) && (keys.data.length === 0 ? <p className="text-sm text-slate-500">This gateway has no keys.</p> : (
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-slate-500">
                <th>Name</th><th>Key</th><th>State</th><th>Models</th><th>Spend / budget</th><th>RPM / TPM</th><th>Expires</th><th />
              </tr></thead>
              <tbody>
                {keys.data.map((k, i) => (
                  <tr key={k.key_id ?? `${k.alias}-${i}`} className="border-t border-slate-100">
                    <td>{k.alias ?? '—'}</td>
                    <td className="font-mono text-xs">{k.display_suffix ?? '—'}</td>
                    <td><span className={`px-2 py-0.5 rounded-full text-xs ${STATE_TONE[k.state]}`}>{k.state}</span></td>
                    <td className="text-xs">{k.models.join(', ') || 'unrestricted'}</td>
                    <td className="text-xs">{k.spend ?? '—'} / {k.max_budget ?? 'unlimited'} {k.budget_duration ? `per ${k.budget_duration}` : ''}</td>
                    <td className="text-xs">{k.rpm_limit ?? '—'} / {k.tpm_limit ?? '—'}</td>
                    <td className="text-xs">{k.expires_at ?? 'never'}</td>
                    <td className="text-xs space-x-2">
                      {canWrite && k.key_id && k.state === 'active' && (<>
                        <button type="button" disabled={busy} onClick={() => run({ op: 'rotate', id, key: k.key_id },
                          (key) => secureGatewayApi.rotateKey(id, k.key_id!, key), `${k.alias ?? 'key'} (rotated)`)}>Rotate</button>
                        <button type="button" disabled={busy} className="text-red-600" onClick={() => run({ op: 'revoke', id, key: k.key_id },
                          (key) => secureGatewayApi.revokeKey(id, k.key_id!, key), k.alias ?? 'key')}>Revoke</button>
                      </>)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ))}
        </SourceState>
      )}
    </div>
  );
}
