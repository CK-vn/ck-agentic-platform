/**
 * GuardrailImportExport: move a guardrail configuration between accounts or back into this
 * one, as a file.
 *
 * Export is the real GetGuardrail of the selected guardrail and version. Import is two
 * steps that mirror the backend: a dry-run validation (writes nothing and shows what would
 * change), then an apply that goes through the approval gate. An apply answered 202 is
 * "waiting for approval, nothing changed", never success. Import creates or overwrites a
 * DRAFT; it does not publish a numbered version.
 */
import { useRef, useState } from 'react';
import {
  downloadJson, exportFileName, guardrailToolsApi, newIdempotencyKey, toolErrorMessage,
  type GatedOutcome, type ImportMode, type ImportReport, type ImportRequest,
} from '../../api/guardrailTools';
import GuardrailTargetSelect from './GuardrailTargetSelect';

const show = (v: unknown) => (v === null || v === undefined ? '—' : typeof v === 'string' ? v : JSON.stringify(v));

export default function GuardrailImportExport() {
  const [templateId, setTemplateId] = useState<string>();
  const [version, setVersion] = useState('DRAFT');
  const [mode, setMode] = useState<ImportMode>('create');
  const [name, setName] = useState('');
  const [text, setText] = useState('');
  const [report, setReport] = useState<ImportReport | null>(null);
  const [outcome, setOutcome] = useState<GatedOutcome | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // One key per confirmed import; a retry of the SAME validated input replays, new input gets a new key.
  const keyRef = useRef<{ fingerprint: string; key: string } | null>(null);

  const parse = (): ImportRequest | string => {
    let envelope: unknown;
    try { envelope = JSON.parse(text); } catch { return 'The file is not valid JSON.'; }
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return 'The file must contain one JSON object.';
    const req: ImportRequest = { envelope: envelope as Record<string, unknown>, mode };
    if (mode === 'create' && name.trim()) req.name = name.trim();
    if (mode === 'replace') {
      if (!templateId) return 'Choose the guardrail to overwrite.';
      req.template_id = templateId;
    }
    return req;
  };

  const exportNow = async () => {
    if (!templateId) return;
    setBusy(true); setError(null);
    try {
      const env = await guardrailToolsApi.exportVersion(templateId, version);
      downloadJson(exportFileName(env.source.guardrail_id, env.source.version), env);
    } catch (e) { setError(toolErrorMessage(e)); } finally { setBusy(false); }
  };

  const validate = async () => {
    setError(null); setOutcome(null); setReport(null);
    const req = parse();
    if (typeof req === 'string') { setError(req); return; }
    setBusy(true);
    try { setReport(await guardrailToolsApi.validateImport(req)); }
    catch (e) { setError(toolErrorMessage(e)); } finally { setBusy(false); }
  };

  const apply = async () => {
    const req = parse();
    if (typeof req === 'string' || !report?.valid) return;
    const fingerprint = JSON.stringify([req, report.config_digest, report.target?.draft_digest]);
    if (keyRef.current?.fingerprint !== fingerprint) keyRef.current = { fingerprint, key: newIdempotencyKey() };
    setBusy(true); setError(null);
    try { setOutcome(await guardrailToolsApi.applyImport(req, keyRef.current.key)); }
    catch (e) { setError(toolErrorMessage(e)); } finally { setBusy(false); }
  };

  const onFile = async (file: File | undefined) => {
    if (!file) return;
    setText(await file.text()); setReport(null); setOutcome(null);
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-900">Import and export</h2>
        <p className="text-sm text-slate-500 mt-1">Files carry the real configuration of one guardrail version. Import creates or overwrites a DRAFT behind the approval gate.</p>
      </div>
      <GuardrailTargetSelect onChange={setTemplateId} label="Guardrail (export source, or import target for Replace)" />
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}

      <section className="space-y-2">
        <h3 className="text-sm font-semibold text-slate-900">Export</h3>
        <div className="flex items-end gap-2">
          <label className="text-sm">Version
            <input aria-label="Version to export" className="block rounded-lg border border-slate-300 px-2 py-1 w-28" value={version} onChange={(e) => setVersion(e.target.value.trim())} />
          </label>
          <button className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm text-white disabled:opacity-50" disabled={!templateId || busy} onClick={exportNow}>Export selected version</button>
        </div>
        <p className="text-xs text-slate-500">DRAFT or a published number. The file name carries the guardrail id and version.</p>
      </section>

      <section className="space-y-2">
        <h3 className="text-sm font-semibold text-slate-900">Import</h3>
        <div className="flex gap-4 text-sm">
          <label><input type="radio" name="import-mode" checked={mode === 'create'} onChange={() => { setMode('create'); setReport(null); }} /> Create a new guardrail</label>
          <label><input type="radio" name="import-mode" checked={mode === 'replace'} onChange={() => { setMode('replace'); setReport(null); }} /> Replace the selected guardrail's DRAFT</label>
        </div>
        {mode === 'create' && (
          <label className="block text-sm">New guardrail name (optional, letters, digits, - and _)
            <input className="block w-full max-w-md rounded-lg border border-slate-300 px-2 py-1" value={name} onChange={(e) => { setName(e.target.value); setReport(null); }} />
          </label>
        )}
        <input type="file" accept="application/json,.json" aria-label="Guardrail export file" onChange={(e) => onFile(e.target.files?.[0])} />
        <textarea aria-label="Export file contents" className="w-full h-40 rounded-lg border border-slate-300 p-2 font-mono text-xs" value={text}
          onChange={(e) => { setText(e.target.value); setReport(null); setOutcome(null); }} placeholder="Paste an export file" />
        <div className="flex gap-2">
          <button className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm disabled:opacity-50" disabled={!text.trim() || busy} onClick={validate}>Validate (dry run, writes nothing)</button>
          <button className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm text-white disabled:opacity-50" disabled={!report?.valid || busy} onClick={apply}>Submit for approval</button>
        </div>
      </section>

      {report && (
        <section data-testid="import-report" className={`rounded-lg border p-3 text-sm ${report.valid ? 'border-emerald-200 bg-emerald-50' : 'border-red-200 bg-red-50'}`}>
          <p className="font-semibold">{report.valid ? 'Valid. Nothing has been written.' : 'Not valid. Nothing was written.'}</p>
          {report.errors.length > 0 && <ul className="list-disc pl-5">{report.errors.map((e) => <li key={e}>{e}</li>)}</ul>}
          {report.warnings.length > 0 && <ul className="list-disc pl-5 text-amber-900">{report.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}
          {report.valid && report.preserved.length > 0 && <p className="mt-1">Carried over unchanged: {report.preserved.join(', ')}.</p>}
          {report.valid && mode === 'replace' && (report.changes.length === 0 ? (
            <p className="mt-1">The file matches the current DRAFT. Applying changes nothing.</p>
          ) : (
            <table className="mt-2 w-full text-xs">
              <thead><tr className="text-left"><th>Setting</th><th>Now</th><th>After import</th></tr></thead>
              <tbody>{report.changes.map((c) => (
                <tr key={c.path} className="border-t border-slate-200 align-top"><td className="font-mono">{c.path}</td><td className="font-mono break-all">{show(c.left)}</td><td className="font-mono break-all">{show(c.right)}</td></tr>
              ))}</tbody>
            </table>
          ))}
        </section>
      )}

      {outcome?.kind === 'pending' && (
        <p role="status" data-testid="import-pending" className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
          Waiting for approval (request {outcome.approvalRequestId}). Nothing has been changed in AWS. After approval the import runs once; it is rejected if the target DRAFT changed in the meantime.
        </p>
      )}
      {outcome?.kind === 'done' && (
        <p role="status" data-testid="import-done" className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm">
          Applied to DRAFT of guardrail {String(outcome.result.guardrail_id ?? '')}. Publish a version to use it in production.
          {outcome.result.previous_snapshot_version ? ` The previous DRAFT was saved as version ${String(outcome.result.previous_snapshot_version)}.` : ''}
        </p>
      )}
    </div>
  );
}
