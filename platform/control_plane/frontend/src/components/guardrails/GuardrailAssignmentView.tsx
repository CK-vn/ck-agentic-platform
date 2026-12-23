/**
 * GuardrailAssignmentView: which guardrail version a gateway enforces, and a gated request
 * to change it.
 *
 * Read side (GET /secure/integrations/{id}/guardrail-binding): the registry's desired
 * binding next to the guardrail the gateway's own config declares, and the rollout. They can
 * disagree, and when they do the state says so. Nothing here is shown as "enforced": declared
 * config is not proof, and observe mode does not enforce.
 *
 * Write side: binding is `guardrail:deploy`, approval-gated. Only a published numeric version
 * can be bound; scope is global only (gateway keys are actor-scoped, there is no verified team
 * source). Approval records the desired binding; the gateway enforces it after a redeploy with
 * the template parameters shown.
 */
import { useEffect, useRef, useState } from 'react';
import { newIdempotencyKey } from '../../api/client';
import { guardrailToolsApi, toolErrorMessage, type VersionRow } from '../../api/guardrailTools';
import { isMeasured, type SourceResult } from '../../api/secure';
import { STATE_TEXT, secureGuardrailsApi, type EffectiveBinding } from '../../api/secureGuardrails';
import { useSecureIntegration } from '../../hooks/useSecureIntegration';
import IntegrationSelector from '../secure/IntegrationSelector';
import GuardrailTargetSelect from './GuardrailTargetSelect';

export default function GuardrailAssignmentView() {
  const { result: list, list: integrations, selected, select } = useSecureIntegration();
  const [eff, setEff] = useState<SourceResult<EffectiveBinding> | null>(null);
  const [reload, setReload] = useState(0);
  const [templateId, setTemplateId] = useState<string>();
  const [versions, setVersions] = useState<VersionRow[] | null>(null);
  const [version, setVersion] = useState<number | null>(null);
  const [mode, setMode] = useState<'enforce' | 'observe'>('enforce');
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const key = useRef<{ sig: string; key: string } | null>(null);

  useEffect(() => {
    setEff(null);
    if (!selected) return;
    secureGuardrailsApi.effectiveBinding(selected.id).then(setEff, (e) => setEff({
      state: 'unavailable', data: null,
      source: { system: 'ck-integration-registry', region: 'n/a', fetched_at: new Date().toISOString(), complete: false, reason: toolErrorMessage(e) },
    }));
  }, [selected, reload]);

  useEffect(() => {
    setVersions(null); setVersion(null);
    if (!templateId) return;
    guardrailToolsApi.versions(templateId).then((r) => {
      const published = isMeasured(r) ? r.data.versions.filter((v) => /^\d+$/.test(v.version)) : [];
      setVersions(published);
      setVersion(published.length ? Number(published[published.length - 1].version) : null);
    }, () => setVersions([]));
  }, [templateId]);

  const submit = async () => {
    if (!selected || !templateId || version === null) return;
    const body = { template_id: templateId, numeric_version: version, mode, scope: 'global' as const };
    const sig = JSON.stringify([selected.id, body]);
    if (key.current?.sig !== sig) key.current = { sig, key: newIdempotencyKey() };  // same request, same key
    setBusy(true); setNotice(null);
    try {
      const out = await secureGuardrailsApi.bind(selected.id, body, key.current.key);
      if (out.kind === 'pending') {
        setNotice(`${out.message} Submit again after it is approved.`);
      } else {
        key.current = null;
        setNotice('Desired binding recorded. The gateway enforces it after a redeploy with the parameters shown above.');
        setReload((n) => n + 1);
      }
    } catch (e) {
      setNotice(`Not submitted: ${toolErrorMessage(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const d = isMeasured(eff) ? eff.data : null;
  return (
    <section className="bg-white rounded-xl border border-slate-200 p-5 space-y-4" data-testid="guardrail-assignment">
      <header>
        <h3 className="text-sm font-semibold text-slate-900">Gateway guardrail binding</h3>
        <p className="text-xs text-slate-500 mt-1">The guardrail version a gateway applies to every request, and its rollout.</p>
      </header>

      {list && list.state !== 'live' && list.state !== 'partial' && (
        <p className="text-sm text-slate-600" data-source-state={list.state}>Gateways could not be listed ({list.source.reason ?? list.state}).</p>
      )}
      {integrations.length > 0 && <IntegrationSelector list={integrations} selectedId={selected?.id ?? null} onSelect={select} />}

      {selected && eff && !d && (
        <p className="text-sm text-slate-600" data-source-state={eff.state}>Binding state unavailable: {eff.source.reason ?? eff.state}.</p>
      )}
      {d && (
        <div className="text-sm space-y-2" data-testid="binding-state" data-state={d.state}>
          <p className="font-medium text-slate-900">{STATE_TEXT[d.state]}</p>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs text-slate-700">
            <dt>Registry (desired)</dt>
            <dd>{d.desired ? `${d.desired.guardrail_id} v${d.desired.numeric_version}, ${d.desired.mode}, revision ${d.desired.revision}` : 'none'}</dd>
            <dt>Gateway config (runtime)</dt>
            <dd>{d.runtime ? `${d.runtime.guardrail_id} v${d.runtime.version}, ${d.runtime.mode}, revision ${d.runtime.revision}` : 'none'}</dd>
            <dt>Rollout</dt>
            <dd>{d.rollout_state} (config v{d.config_parameter_version ?? '?'}, observed {d.observed_revision ?? 'unknown'})</dd>
            <dt>Enforcement</dt>
            <dd>{d.enforcement === 'not_enforced' ? 'Observe mode: records would-block, does not enforce' : 'Unverified until a gateway canary proves it'}</dd>
            {d.supported_paths.length > 0 && (<><dt>Scanned routes</dt><dd>{d.supported_paths.join(', ')}; every other route is refused. Streams are buffered and scanned before release.</dd></>)}
          </dl>
          {d.runtime_issues.length > 0 && <p className="text-xs text-red-700">Config issues: {d.runtime_issues.join(', ')}</p>}
          {d.template_parameters && d.state !== 'configured' && (
            <pre className="text-xs bg-slate-50 rounded p-2" data-testid="template-parameters">{JSON.stringify(d.template_parameters, null, 2)}</pre>
          )}
        </div>
      )}

      {selected && (
        <div className="border-t border-slate-100 pt-4 space-y-3">
          <GuardrailTargetSelect onChange={(id) => setTemplateId(id)} label="Guardrail to bind" />
          {versions && versions.length === 0 && <p className="text-sm text-slate-600">This guardrail has no published version. Publish one first; DRAFT is never bound.</p>}
          {versions && versions.length > 0 && (
            <div className="flex flex-wrap gap-3 items-end">
              <label className="block">
                <span className="block text-xs font-medium text-slate-600 mb-1">Published version</span>
                <select value={version ?? ''} onChange={(e) => setVersion(Number(e.target.value))} className="px-3 py-2 border border-slate-200 rounded-lg text-sm">
                  {versions.map((v) => <option key={v.version} value={v.version}>Version {v.version}</option>)}
                </select>
              </label>
              <label className="block">
                <span className="block text-xs font-medium text-slate-600 mb-1">Mode</span>
                <select value={mode} onChange={(e) => setMode(e.target.value as 'enforce' | 'observe')} className="px-3 py-2 border border-slate-200 rounded-lg text-sm">
                  <option value="enforce">Enforce (block / anonymize)</option>
                  <option value="observe">Observe (record would-block only)</option>
                </select>
              </label>
              <button type="button" onClick={submit} disabled={busy || version === null} data-testid="bind-submit"
                className="px-4 py-2 rounded-lg bg-slate-900 text-white text-sm disabled:opacity-50">
                {busy ? 'Submitting…' : 'Request binding'}
              </button>
            </div>
          )}
          <p className="text-xs text-slate-500">Scope: every request on this gateway. Team and key scopes are not offered: keys are not team-attributed by a verified source.</p>
          {notice && <p role="status" className="text-sm text-slate-800" data-testid="bind-notice">{notice}</p>}
        </div>
      )}
    </section>
  );
}
