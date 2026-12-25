/**
 * GuardrailAssignmentView: which guardrail version a gateway enforces, and a gated request
 * to change it.
 *
 * Read side (GET /secure/integrations/{id}/guardrail-binding): the registry's desired
 * binding next to the guardrail the gateway's own config declares, and the rollout. They can
 * disagree, and when they do the state says so. Nothing here is shown as "enforced": declared
 * config is not proof, and observe mode does not enforce.
 *
 * Write side, two approval-gated `guardrail:deploy` commands:
 *  - bind: record the desired binding (published numeric version only, global scope only:
 *    gateway keys are actor-scoped and there is no verified team source);
 *  - rollout: redeploy the gateway through the existing deployment pipeline with
 *    server-derived parameters (no body). A started pipeline is not enforcement: the state
 *    stays pending until the gateway config, the running image and the ECS rollout match.
 */
import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { newIdempotencyKey } from '../../api/client';
import { guardrailToolsApi, toolErrorMessage, type VersionRow } from '../../api/guardrailTools';
import { isMeasured, type SourceResult } from '../../api/secure';
import { STATE_TEXT, secureGuardrailsApi, type EffectiveBinding } from '../../api/secureGuardrails';
import { useSecureIntegration } from '../../hooks/useSecureIntegration';
import IntegrationSelector from '../secure/IntegrationSelector';
import GuardrailTargetSelect from './GuardrailTargetSelect';
import { readyVersions, versionsHref } from './guardrailIdentity';

export default function GuardrailAssignmentView() {
  const { result: list, list: integrations, selected, select } = useSecureIntegration();
  const [eff, setEff] = useState<SourceResult<EffectiveBinding> | null>(null);
  const [reload, setReload] = useState(0);
  const [templateId, setTemplateId] = useState<string>();
  const [versions, setVersions] = useState<VersionRow[] | null>(null);
  const [versionsError, setVersionsError] = useState<string | null>(null);
  const [version, setVersion] = useState<number | null>(null);
  const [mode, setMode] = useState<'enforce' | 'observe'>('enforce');
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const key = useRef<{ sig: string; key: string } | null>(null);
  const rolloutKey = useRef<{ sig: string; key: string } | null>(null);
  const [rolloutNotice, setRolloutNotice] = useState<string | null>(null);

  useEffect(() => {
    setEff(null);
    if (!selected) return;
    secureGuardrailsApi.effectiveBinding(selected.id).then(setEff, (e) => setEff({
      state: 'unavailable', data: null,
      source: { system: 'ck-integration-registry', region: 'n/a', fetched_at: new Date().toISOString(), complete: false, reason: toolErrorMessage(e) },
    }));
  }, [selected, reload]);

  useEffect(() => {
    setVersions(null); setVersion(null); setVersionsError(null);
    if (!templateId) return;
    let live = true;
    guardrailToolsApi.versions(templateId).then((r) => {
      if (!live) return;
      if (!isMeasured(r)) { setVersionsError(r.source.reason ?? r.state); return; }  // not "none published"
      const published = readyVersions(r.data.versions);
      setVersions(published);
      setVersion(published.length ? Number(published[0].version) : null);
    }, (e) => live && setVersionsError(toolErrorMessage(e)));
    return () => { live = false; };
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
        setNotice('Desired binding recorded. Nothing changed on the gateway yet: request a rollout to apply it.');
        setReload((n) => n + 1);
      }
    } catch (e) {
      setNotice(`Not submitted: ${toolErrorMessage(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const rollout = async () => {
    if (!selected) return;
    const sig = JSON.stringify([selected.id, d?.desired]);
    if (rolloutKey.current?.sig !== sig) rolloutKey.current = { sig, key: newIdempotencyKey() };
    setBusy(true); setRolloutNotice(null);
    try {
      const out = await secureGuardrailsApi.rollout(selected.id, rolloutKey.current.key);
      if (out.kind === 'pending') {
        setRolloutNotice(`${out.message} Submit the rollout again after it is approved.`);
      } else {
        rolloutKey.current = null;
        setRolloutNotice('The gateway redeploy started. Enforcement is not confirmed until the state below reads configured.');
        setReload((n) => n + 1);
      }
    } catch (e) {
      setRolloutNotice(`Rollout not started: ${toolErrorMessage(e)}`);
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
            <dt>Running image</dt>
            <dd className="break-all">{d.runtime_image ? `${d.runtime_image.image_digest ?? 'no digest'} (${d.runtime_image.image}, rollout ${d.runtime_image.rollout})` : 'not read'}
              {d.expected_image_digest ? `; expected ${d.expected_image_digest} (${d.expected_image_tag})` : ''}</dd>
            <dt>Enforcement</dt>
            <dd>{d.enforcement === 'not_enforced' ? 'Observe mode: records would-block, does not enforce' : 'Unverified until a gateway canary proves it'}</dd>
            {d.supported_paths.length > 0 && (<><dt>Scanned routes</dt><dd>{d.supported_paths.join(', ')}; every other route is refused. Streams are buffered and scanned before release.</dd></>)}
          </dl>
          {d.runtime_issues.length > 0 && <p className="text-xs text-red-700">Config issues: {d.runtime_issues.join(', ')}</p>}
          {d.rollout_target_issue && <p className="text-xs text-red-700">Rollout target: {d.rollout_target_issue}</p>}
          {d.template_parameters && d.state !== 'configured' && (
            <>
              <pre className="text-xs bg-slate-50 rounded p-2" data-testid="template-parameters">{JSON.stringify(d.template_parameters, null, 2)}</pre>
              <button type="button" onClick={rollout} disabled={busy} data-testid="rollout-submit"
                className="px-4 py-2 rounded-lg border border-slate-300 text-sm disabled:opacity-50">
                {busy ? 'Submitting…' : 'Request rollout (gateway redeploy)'}
              </button>
            </>
          )}
          {rolloutNotice && <p role="status" className="text-sm text-slate-800" data-testid="rollout-notice">{rolloutNotice}</p>}
        </div>
      )}

      {selected && (
        <div className="border-t border-slate-100 pt-4 space-y-3">
          <GuardrailTargetSelect onChange={(id) => setTemplateId(id)} label="Guardrail to bind" />
          {versionsError && <p role="alert" className="text-sm text-red-700">Versions could not be read: {versionsError}</p>}
          {templateId && versions && versions.length === 0 && (
            <p className="text-sm text-slate-600">
              This guardrail has no published version, and DRAFT is never bound. <Link to={versionsHref(templateId)} className="underline">Publish a version</Link> first.
            </p>
          )}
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
