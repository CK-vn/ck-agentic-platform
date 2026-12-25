/**
 * GuardrailPlayground: send one text through a selected guardrail version with Bedrock
 * ApplyGuardrail (POST /secure/guardrails/evaluate) and show the verdict it returned.
 *
 * What it shows is exactly the server's answer: allowed, blocked, anonymized (with the
 * transformed text) or error. Nothing is computed in the browser. It is a standalone
 * guardrail call, NOT proof that gateway inference is protected; the result says so every
 * time. A published numeric version is the only thing a gateway can bind; DRAFT can be tried
 * here only as test traffic. Every call is paid and audited.
 */
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { guardrailToolsApi, toolErrorMessage, type VersionRow } from '../../api/guardrailTools';
import { isMeasured } from '../../api/secure';
import { OUTCOME_TEXT, secureGuardrailsApi, type GuardrailEvaluation } from '../../api/secureGuardrails';
import GuardrailTargetSelect from './GuardrailTargetSelect';
import { readyVersions, versionsHref } from './guardrailIdentity';

const OUTCOME_STYLE: Record<GuardrailEvaluation['outcome'], string> = {
  allowed: 'border-emerald-200 bg-emerald-50 text-emerald-900',
  blocked: 'border-red-200 bg-red-50 text-red-900',
  anonymized: 'border-amber-200 bg-amber-50 text-amber-900',
  error: 'border-slate-300 bg-slate-50 text-slate-900',
};

export default function GuardrailPlayground() {
  const [templateId, setTemplateId] = useState<string>();
  const [versions, setVersions] = useState<VersionRow[] | null>(null);
  const [versionsError, setVersionsError] = useState<string | null>(null);
  const [version, setVersion] = useState('');
  const [direction, setDirection] = useState<'INPUT' | 'OUTPUT'>('INPUT');
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<GuardrailEvaluation | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setVersions(null); setVersionsError(null); setVersion(''); setResult(null);
    if (!templateId) return;
    let live = true;
    guardrailToolsApi.versions(templateId).then((r) => {
      if (!live) return;
      if (!isMeasured(r)) { setVersionsError(r.source.reason ?? r.state); return; }
      const published = readyVersions(r.data.versions);
      setVersions(published);
      setVersion(published.length ? published[0].version : '');  // DRAFT is only ever a deliberate choice
    }, (e) => live && setVersionsError(toolErrorMessage(e)));
    return () => { live = false; };
  }, [templateId]);

  const run = async () => {
    if (!templateId || !version || !text.trim()) return;
    setBusy(true); setError(null); setResult(null);
    try {
      setResult(await secureGuardrailsApi.evaluate({ template_id: templateId, version, direction, text, is_test: true }));
    } catch (e) {
      setError(toolErrorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="bg-white rounded-xl border border-slate-200 p-5 space-y-4" data-testid="guardrail-playground">
      <header>
        <h3 className="text-sm font-semibold text-slate-900">Guardrail playground</h3>
        <p className="text-xs text-slate-500 mt-1">
          One Bedrock ApplyGuardrail call on the selected version. Paid test traffic, audited. This tests the guardrail
          alone; it does not show that gateway requests are protected.
        </p>
      </header>

      <GuardrailTargetSelect onChange={(id) => setTemplateId(id)} />

      {versionsError && <p role="alert" className="text-sm text-red-700">Versions could not be read: {versionsError}</p>}
      {templateId && versions && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <label className="block">
            <span className="block text-xs font-medium text-slate-600 mb-1">Version</span>
            <select value={version} onChange={(e) => setVersion(e.target.value)} data-testid="playground-version"
              className="w-full px-3 py-2 border border-slate-200 rounded-lg text-sm">
              {versions.length === 0 && <option value="">No published version</option>}
              {versions.map((v) => <option key={v.version} value={v.version}>Version {v.version}</option>)}
              <option value="DRAFT">DRAFT (test only, never bound to a gateway)</option>
            </select>
          </label>
          <label className="block">
            <span className="block text-xs font-medium text-slate-600 mb-1">Check as</span>
            <select value={direction} onChange={(e) => setDirection(e.target.value as 'INPUT' | 'OUTPUT')}
              className="w-full px-3 py-2 border border-slate-200 rounded-lg text-sm">
              <option value="INPUT">User input (pre-call)</option>
              <option value="OUTPUT">Model output (post-call)</option>
            </select>
          </label>
        </div>
      )}

      {templateId && versions?.length === 0 && (
        <p className="text-sm text-amber-900" data-testid="playground-draft-only">
          This guardrail has only a DRAFT. <Link to={versionsHref(templateId)} className="underline">Publish a version</Link> before you rely on it;
          a gateway never uses the DRAFT.
        </p>
      )}

      {templateId && versions && (
        <>
          <label className="block">
            <span className="block text-xs font-medium text-slate-600 mb-1">Text</span>
            <textarea value={text} onChange={(e) => setText(e.target.value)} rows={4} maxLength={20000}
              data-testid="playground-text" className="w-full px-3 py-2 border border-slate-200 rounded-lg text-sm" />
          </label>
          <button type="button" onClick={run} disabled={busy || !version || !text.trim()} data-testid="playground-run"
            className="px-4 py-2 rounded-lg bg-slate-900 text-white text-sm disabled:opacity-50">
            {busy ? 'Checking…' : 'Check with Bedrock'}
          </button>
        </>
      )}

      {error && <p role="alert" className="text-sm text-red-700">The check did not run: {error}</p>}

      {result && (
        <div className={`rounded-lg border p-4 text-sm space-y-2 ${OUTCOME_STYLE[result.outcome]}`} data-testid="playground-result"
          data-outcome={result.outcome}>
          <p className="font-medium">{OUTCOME_TEXT[result.outcome]}</p>
          {result.error_code && <p>Reason: {result.error_code}</p>}
          {result.policies.length > 0 && (
            <ul className="list-disc pl-5">
              {result.policies.map((p, i) => <li key={i}>{p.policy} {p.name ?? ''}: {p.action.toLowerCase()}</li>)}
            </ul>
          )}
          {result.outcome === 'anonymized' && result.transformed_text !== null && (
            <div>
              <p className="text-xs font-medium">Text that would be forwarded</p>
              <pre className="whitespace-pre-wrap text-xs mt-1" data-testid="playground-transformed">{result.transformed_text}</pre>
            </div>
          )}
          <p className="text-xs opacity-80">
            Guardrail {result.guardrail_id} version {result.version}, {result.direction.toLowerCase()}, at {new Date(result.evaluated_at).toLocaleString()}.
            Standalone ApplyGuardrail result, not gateway enforcement evidence.
            {result.audit === 'incomplete' ? ' The closing audit event could not be recorded.' : ''}
          </p>
        </div>
      )}
    </section>
  );
}
