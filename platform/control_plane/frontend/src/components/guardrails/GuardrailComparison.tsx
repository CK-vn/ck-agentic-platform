/**
 * GuardrailComparison: the semantic difference between two REAL snapshots of one guardrail.
 * Each side is its own GetGuardrail for the chosen version; nothing is sampled or sketched.
 */
import { useEffect, useState } from 'react';
import { guardrailToolsApi, toolErrorMessage, type Comparison, type VersionList } from '../../api/guardrailTools';
import type { SourceResult } from '../../api/secure';
import { SourceState } from '../secure/SourceState';
import GuardrailTargetSelect from './GuardrailTargetSelect';

const show = (v: unknown) => (v === null || v === undefined ? '—' : typeof v === 'string' ? v : JSON.stringify(v));

export default function GuardrailComparison() {
  const [templateId, setTemplateId] = useState<string>();
  const [versions, setVersions] = useState<string[] | null>(null);
  const [left, setLeft] = useState('');
  const [right, setRight] = useState('');
  const [result, setResult] = useState<SourceResult<Comparison> | null>(null);
  const [error, setError] = useState<string | null>(null);

  const choose = (id: string | undefined) => {
    setTemplateId(id); setVersions(null); setResult(null); setError(null); setLeft(''); setRight('');
  };

  useEffect(() => {
    if (!templateId) return;
    let live = true;
    guardrailToolsApi.versions(templateId)
      .then((r: SourceResult<VersionList>) => {
        if (!live) return;
        if (r.data) setVersions(r.data.versions.map((v) => v.version));
        else setError(`Versions could not be read (${r.source.reason ?? r.state}).`);
      })
      .catch((e) => live && setError(toolErrorMessage(e)));
    return () => { live = false; };
  }, [templateId]);

  const run = async () => {
    if (!templateId || !left || !right) return;
    setError(null); setResult(null);
    try { setResult(await guardrailToolsApi.compare(templateId, left, right)); }
    catch (e) { setError(toolErrorMessage(e)); }
  };

  const options = (versions ?? []).map((v) => <option key={v} value={v}>{v}</option>);

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-slate-900">Compare versions</h2>
        <p className="text-sm text-slate-500 mt-1">Two real snapshots read from AWS Bedrock, compared member by member.</p>
      </div>
      <GuardrailTargetSelect onChange={choose} />
      {!templateId && <p className="text-sm text-slate-600">Choose a guardrail to pick two of its versions.</p>}
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      {versions && (
        <div className="flex items-end gap-3">
          <label className="text-sm">Left
            <select aria-label="Left version" className="block rounded-lg border border-slate-300 px-2 py-1" value={left} onChange={(e) => setLeft(e.target.value)}>
              <option value="">Select</option>{options}
            </select>
          </label>
          <label className="text-sm">Right
            <select aria-label="Right version" className="block rounded-lg border border-slate-300 px-2 py-1" value={right} onChange={(e) => setRight(e.target.value)}>
              <option value="">Select</option>{options}
            </select>
          </label>
          <button className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm text-white disabled:opacity-50" disabled={!left || !right} onClick={run}>Compare</button>
        </div>
      )}
      {result && (
        <SourceState state={result.state} source={result.source} title="Comparison">
          {result.data && (result.data.identical ? (
            <p className="text-sm text-slate-700">Versions {result.data.left.version} and {result.data.right.version} have identical configuration.</p>
          ) : (
            <table className="w-full text-sm" data-testid="comparison-changes">
              <thead><tr className="text-left text-slate-500"><th className="py-1">Setting</th><th>{result.data.left.version}</th><th>{result.data.right.version}</th></tr></thead>
              <tbody>
                {result.data.changes.map((c) => (
                  <tr key={c.path} className="border-t border-slate-100 align-top">
                    <td className="py-1 font-mono text-xs">{c.path}</td>
                    <td className="font-mono text-xs break-all">{show(c.left)}</td>
                    <td className="font-mono text-xs break-all">{show(c.right)}</td>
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
