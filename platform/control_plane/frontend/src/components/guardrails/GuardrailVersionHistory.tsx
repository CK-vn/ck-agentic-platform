/**
 * GuardrailVersionHistory: the versions AWS holds for one tracked guardrail (DRAFT plus
 * every published number), read live from Bedrock.
 *
 * AWS records no author or reason for a version, so none is shown. "Control plane events"
 * are only what this control plane recorded itself, and the panel says that history before
 * tracking began is absent. A failed read is shown as a failure, never as "no versions".
 */
import { useEffect, useState } from 'react';
import {
  downloadJson, exportFileName, guardrailToolsApi, toolErrorMessage,
  type Snapshot, type VersionList,
} from '../../api/guardrailTools';
import type { SourceResult } from '../../api/secure';
import { SourceState } from '../secure/SourceState';
import GuardrailPublishPanel from './GuardrailPublishPanel';
import GuardrailTargetSelect from './GuardrailTargetSelect';
import { readyVersions } from './guardrailIdentity';

export default function GuardrailVersionHistory() {
  const [templateId, setTemplateId] = useState<string>();
  const [result, setResult] = useState<SourceResult<VersionList> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [reads, setReads] = useState(0);
  // From the last read that worked. A later failed read must not remove the publish panel and
  // with it the message that a version was just published.
  const [hasVersion, setHasVersion] = useState<boolean | null>(null);

  useEffect(() => { setResult(null); setSnapshot(null); setHasVersion(null); }, [templateId]);

  useEffect(() => {
    setError(null);
    if (!templateId) return;
    let live = true;
    guardrailToolsApi.versions(templateId)
      .then((r) => {
        if (!live) return;
        setResult(r);
        if (r.data) setHasVersion(readyVersions(r.data.versions).length > 0);
      })
      .catch((e) => { if (live) { setResult(null); setError(toolErrorMessage(e)); } });
    return () => { live = false; };
  }, [templateId, reads]);

  const view = async (version: string) => {
    if (!templateId) return;
    setBusy(version); setError(null);
    try {
      const r = await guardrailToolsApi.version(templateId, version);
      if (r.data) setSnapshot(r.data);
      else setError(`Version ${version} could not be read (${r.source.reason ?? r.state}).`);
    } catch (e) { setError(toolErrorMessage(e)); } finally { setBusy(null); }
  };

  const download = async (version: string) => {
    if (!templateId) return;
    setBusy(version); setError(null);
    try {
      const env = await guardrailToolsApi.exportVersion(templateId, version);
      downloadJson(exportFileName(env.source.guardrail_id, env.source.version), env);
    } catch (e) { setError(toolErrorMessage(e)); } finally { setBusy(null); }
  };

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-slate-900">Version history</h2>
        <p className="text-sm text-slate-500 mt-1">Versions as AWS Bedrock lists them. AWS records no author, so none is shown.</p>
      </div>
      <GuardrailTargetSelect onChange={setTemplateId} />
      {!templateId && <p className="text-sm text-slate-600">Choose a guardrail to read its versions from AWS.</p>}
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      {/* key: a request belongs to one template. */}
      {templateId && hasVersion !== null && (
        <GuardrailPublishPanel key={templateId} templateId={templateId} hasVersion={hasVersion}
          onSettled={() => setReads((n) => n + 1)} />
      )}
      {templateId && (
        <button type="button" className="text-sm text-blue-700 underline" onClick={() => setReads((n) => n + 1)}>Read the versions again</button>
      )}
      {result && (
        <SourceState state={result.state} source={result.source} title="Versions">
          {result.data && (
            <div className="space-y-4">
              <table className="w-full text-sm">
                <thead><tr className="text-left text-slate-500"><th className="py-1">Version</th><th>Status</th><th>Updated</th><th>Description</th><th /></tr></thead>
                <tbody>
                  {result.data.versions.map((v) => (
                    <tr key={v.version} className="border-t border-slate-100">
                      <td className="py-1"><span className="font-mono">{v.version}</span>{v.version === 'DRAFT' ? ' (can change, not for use)' : ''}</td>
                      <td>{v.status ?? '—'}</td>
                      <td>{v.updated_at ?? '—'}</td>
                      <td>{v.description ?? '—'}</td>
                      <td className="text-right space-x-2">
                        <button className="text-blue-700 underline" disabled={busy === v.version} onClick={() => view(v.version)}>View configuration</button>
                        <button className="text-blue-700 underline" disabled={busy === v.version} onClick={() => download(v.version)}>Export</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div>
                <h3 className="text-sm font-semibold text-slate-900">Recorded by this control plane</h3>
                <p className="text-xs text-slate-500">{result.data.history_note}</p>
                {result.data.control_plane_events.length === 0 ? (
                  <p className="text-sm text-slate-600 mt-1">No events recorded for this guardrail.</p>
                ) : (
                  <ul className="mt-1 text-sm">
                    {result.data.control_plane_events.map((e, i) => (
                      <li key={`${e.timestamp}-${i}`}>{e.timestamp}: {e.status}{e.message ? ` (${e.message})` : ''}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </SourceState>
      )}
      {snapshot && (
        <div data-testid="version-snapshot">
          <h3 className="text-sm font-semibold text-slate-900">Version {snapshot.version} (digest {snapshot.digest.slice(0, 12)})</h3>
          <pre className="mt-1 max-h-96 overflow-auto rounded-lg bg-slate-50 p-3 text-xs">{JSON.stringify(snapshot.config, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}
