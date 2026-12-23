/**
 * AutomatedReasoningPanel: Bedrock Automated Reasoning, as AWS exposes it.
 *
 * Capability is probed with one real read. When this account, region or role cannot use
 * it, the panel says which and offers no form. Create and build are gated commands, so a
 * submit is "waiting for approval" until approved; the build status shown is whatever AWS
 * returns for that workflow, refreshed only when you ask. No policy table is drawn here:
 * the inventory is the existing Govern read, and a policy's rules live in AWS.
 *
 * Policy tests: a request STARTS AWS's test workflow (gated, and it counts as test traffic).
 * Whether it finished, passed or failed is read back from AWS per test case; nothing here
 * infers completion. If the installed SDK cannot run the workflow the section says so.
 */
import { useEffect, useRef, useState } from 'react';
import { governAutomatedReasoningApi, type AwsAutomatedReasoningCoverageResponse } from '../../api/client';
import {
  guardrailToolsApi, newIdempotencyKey, toolErrorMessage, type GatedOutcome,
} from '../../api/guardrailTools';
import { SourceState } from '../secure/SourceState';

type Capability = Awaited<ReturnType<typeof guardrailToolsApi.arCapability>>;
type BuildStatus = Awaited<ReturnType<typeof guardrailToolsApi.arBuildStatus>>;
type TestResults = Awaited<ReturnType<typeof guardrailToolsApi.arTestResults>>;

const BLOCKED_TEXT: Record<string, string> = {
  permission_denied: 'This role is not permitted to call Automated Reasoning in this account and region.',
  unsupported: 'Automated Reasoning is not supported in this account and region.',
  not_configured: 'Automated Reasoning is not configured.',
};

function Outcome({ o }: { o: GatedOutcome | null }) {
  if (!o) return null;
  if (o.kind === 'pending') {
    return <p role="status" className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">Waiting for approval (request {o.approvalRequestId}). Nothing has been changed in AWS.</p>;
  }
  return <p role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm">Submitted to AWS: {Object.entries(o.result).map(([k, v]) => `${k} ${String(v)}`).join(', ')}.</p>;
}

export default function AutomatedReasoningPanel() {
  const [cap, setCap] = useState<Capability | null>(null);
  const [inventory, setInventory] = useState<AwsAutomatedReasoningCoverageResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [policyArn, setPolicyArn] = useState('');
  const [docName, setDocName] = useState('policy.txt');
  const [docText, setDocText] = useState('');
  const [created, setCreated] = useState<GatedOutcome | null>(null);
  const [built, setBuilt] = useState<GatedOutcome | null>(null);
  const [buildId, setBuildId] = useState('');
  const [status, setStatus] = useState<BuildStatus | null>(null);
  const [testCap, setTestCap] = useState<Capability | null>(null);
  const [testCaseId, setTestCaseId] = useState('');
  const [tested, setTested] = useState<GatedOutcome | null>(null);
  const [testResults, setTestResults] = useState<TestResults | null>(null);
  const [busy, setBusy] = useState(false);
  const keys = useRef<Record<string, { fp: string; key: string }>>({});

  const keyFor = (slot: string, body: unknown) => {
    const fp = JSON.stringify(body);
    if (keys.current[slot]?.fp !== fp) keys.current[slot] = { fp, key: newIdempotencyKey() };
    return keys.current[slot].key;
  };

  useEffect(() => {
    let live = true;
    guardrailToolsApi.arCapability().then((r) => live && setCap(r)).catch((e) => live && setError(toolErrorMessage(e)));
    guardrailToolsApi.arCapability(true).then((r) => live && setTestCap(r)).catch(() => {});
    governAutomatedReasoningApi.coverage().then((r) => live && setInventory(r)).catch(() => {});
    return () => { live = false; };
  }, []);

  const state = cap?.data?.capability.state;
  const usable = state === 'available';

  const submit = async (fn: () => Promise<GatedOutcome>, set: (o: GatedOutcome) => void) => {
    setBusy(true); setError(null);
    try { set(await fn()); } catch (e) { setError(toolErrorMessage(e)); } finally { setBusy(false); }
  };

  const createPolicy = () => {
    const body = { name: name.trim(), ...(description.trim() ? { description: description.trim() } : {}) };
    return submit(() => guardrailToolsApi.arCreatePolicy(body, keyFor('create', body)), setCreated);
  };
  const startBuild = () => {
    const body = { policy_arn: policyArn.trim(), document_text: docText, document_name: docName.trim() };
    return submit(() => guardrailToolsApi.arStartBuild(body, keyFor('build', body)), (o) => {
      setBuilt(o);
      if (o.kind === 'done' && typeof o.result.build_workflow_id === 'string') setBuildId(o.result.build_workflow_id);
    });
  };
  const startTests = () => {
    const body = { policy_arn: policyArn.trim(), build_workflow_id: buildId.trim(), ...(testCaseId.trim() ? { test_case_id: testCaseId.trim() } : {}) };
    return submit(() => guardrailToolsApi.arStartTests(body, keyFor('tests', body)), setTested);
  };
  const readTests = async () => {
    setBusy(true); setError(null); setTestResults(null);
    try { setTestResults(await guardrailToolsApi.arTestResults(policyArn.trim(), buildId.trim())); }
    catch (e) { setError(toolErrorMessage(e)); } finally { setBusy(false); }
  };
  const testsUsable = testCap?.data?.capability.state === 'available';
  const refreshStatus = async () => {
    setBusy(true); setError(null); setStatus(null);
    try { setStatus(await guardrailToolsApi.arBuildStatus(policyArn.trim(), buildId.trim())); }
    catch (e) { setError(toolErrorMessage(e)); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-900">Automated Reasoning</h2>
        <p className="text-sm text-slate-500 mt-1">Create a policy and start a build from a document. AWS runs the build; this page only submits it and reports AWS's status.</p>
      </div>
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      {!cap && !error && <p className="text-sm text-slate-600">Checking whether Automated Reasoning can be used here.</p>}
      {cap && (
        <SourceState state={cap.state} source={cap.source} title="Automated Reasoning capability">
          {cap.data && (usable ? (
            <p className="text-sm text-slate-700">Available in {cap.data.region}.</p>
          ) : (
            <p role="alert" className="text-sm text-slate-800">{BLOCKED_TEXT[state ?? ''] ?? `Blocked: ${state}`}{cap.data.capability.reason ? ` (${cap.data.capability.reason})` : ''}</p>
          ))}
        </SourceState>
      )}

      {inventory && (
        <section className="text-sm" data-testid="ar-inventory">
          <h3 className="font-semibold text-slate-900">Existing policies (read from AWS)</h3>
          {inventory.policies_total === null ? (
            <p className="text-slate-600">The policy list could not be read{inventory.policy_inventory_note ? `: ${inventory.policy_inventory_note}` : '.'} This is not zero.</p>
          ) : inventory.policies.length === 0 ? (
            <p className="text-slate-600">AWS reports no Automated Reasoning policies in {inventory.region}.</p>
          ) : (
            <ul className="list-disc pl-5">{inventory.policies.map((p) => <li key={p.policy_id}>{p.name} (version {p.version})</li>)}</ul>
          )}
        </section>
      )}

      {usable && (
        <>
          <section className="space-y-2">
            <h3 className="text-sm font-semibold text-slate-900">Create a policy</h3>
            <input aria-label="Policy name" className="block w-full max-w-md rounded-lg border border-slate-300 px-2 py-1 text-sm" placeholder="Policy name" value={name} onChange={(e) => setName(e.target.value)} />
            <input aria-label="Policy description" className="block w-full max-w-md rounded-lg border border-slate-300 px-2 py-1 text-sm" placeholder="Description (optional)" value={description} onChange={(e) => setDescription(e.target.value)} />
            <button className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm text-white disabled:opacity-50" disabled={!name.trim() || busy} onClick={createPolicy}>Submit for approval</button>
            <Outcome o={created} />
            {created?.kind === 'done' && typeof created.result.policy_arn === 'string' && (
              <button className="text-sm text-blue-700 underline" onClick={() => setPolicyArn(String(created.result.policy_arn))}>Use this policy for a build</button>
            )}
          </section>
          <section className="space-y-2">
            <h3 className="text-sm font-semibold text-slate-900">Start a build from a document</h3>
            <input aria-label="Policy ARN" className="block w-full max-w-xl rounded-lg border border-slate-300 px-2 py-1 text-sm font-mono" placeholder="Policy ARN" value={policyArn} onChange={(e) => setPolicyArn(e.target.value)} />
            <input aria-label="Document name" className="block w-full max-w-md rounded-lg border border-slate-300 px-2 py-1 text-sm" value={docName} onChange={(e) => setDocName(e.target.value)} />
            <textarea aria-label="Document text" className="w-full h-32 rounded-lg border border-slate-300 p-2 text-sm" placeholder="Plain text of the rules to ingest" value={docText} onChange={(e) => setDocText(e.target.value)} />
            <p className="text-xs text-slate-500">Only policies created from this page (tagged managed-by control-plane, in this account and region) can be built or tested; any other ARN is refused. The approval records the document's name and hash, not its text. After approval, submit again with the same text to start the build.</p>
            <button className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm text-white disabled:opacity-50" disabled={!policyArn.trim() || !docText.trim() || busy} onClick={startBuild}>Submit build</button>
            <Outcome o={built} />
          </section>
          <section className="space-y-2">
            <h3 className="text-sm font-semibold text-slate-900">Build status</h3>
            <input aria-label="Build workflow id" className="block w-full max-w-xl rounded-lg border border-slate-300 px-2 py-1 text-sm font-mono" placeholder="Build workflow id" value={buildId} onChange={(e) => setBuildId(e.target.value)} />
            <button className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm disabled:opacity-50" disabled={!policyArn.trim() || !buildId.trim() || busy} onClick={refreshStatus}>Read status from AWS</button>
            {status && (
              <SourceState state={status.state} source={status.source} title="Build workflow">
                {status.data && <p data-testid="ar-build-status" className="text-sm">Status: <strong>{status.data.status}</strong> ({status.data.build_workflow_type}, updated {status.data.updated_at ?? 'unknown'})</p>}
              </SourceState>
            )}
          </section>
          <section className="space-y-2" data-testid="ar-tests">
            <h3 className="text-sm font-semibold text-slate-900">Policy tests</h3>
            {testCap && !testsUsable ? (
              <p role="alert" className="text-sm text-slate-800">
                Policy tests are blocked here: {testCap.data ? (BLOCKED_TEXT[testCap.data.capability.state] ?? testCap.data.capability.state) : `capability could not be checked (${testCap.source.reason ?? testCap.state})`}
                {testCap.data?.capability.reason ? ` (${testCap.data.capability.reason})` : ''}. No test can be started.
              </p>
            ) : (
              <>
                <p className="text-xs text-slate-500">Uses the policy ARN and build workflow id above. Starting a run needs approval and is audited as test traffic. Leave the test case id empty to run all of the policy's test cases.</p>
                <input aria-label="Test case id" className="block w-full max-w-xs rounded-lg border border-slate-300 px-2 py-1 text-sm font-mono" placeholder="Test case id (optional)" value={testCaseId} onChange={(e) => setTestCaseId(e.target.value)} />
                <div className="flex gap-2">
                  <button className="rounded-lg bg-blue-600 px-3 py-1.5 text-sm text-white disabled:opacity-50" disabled={!policyArn.trim() || !buildId.trim() || busy || !testsUsable} onClick={startTests}>Request a test run (needs approval)</button>
                  <button className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm disabled:opacity-50" disabled={!policyArn.trim() || !buildId.trim() || busy} onClick={readTests}>Read test results from AWS</button>
                </div>
                <Outcome o={tested} />
                {testResults && (
                  <SourceState state={testResults.state} source={testResults.source} title="Test results">
                    {testResults.data && (testResults.data.results.length === 0 ? (
                      <p className="text-sm text-slate-700">AWS returned no test results for this build. That is not a pass.</p>
                    ) : (
                      <table className="w-full text-sm" data-testid="ar-test-results">
                        <thead><tr className="text-left text-slate-500"><th>Test case</th><th>AWS run status</th><th>Result</th><th>Findings</th></tr></thead>
                        <tbody>{testResults.data.results.map((r) => (
                          <tr key={r.test_case_id} className="border-t border-slate-100"><td className="font-mono">{r.test_case_id}</td><td>{r.run_status}</td><td>{r.run_result ?? '—'}</td><td>{r.aggregated_findings ?? '—'}</td></tr>
                        ))}</tbody>
                      </table>
                    ))}
                  </SourceState>
                )}
              </>
            )}
          </section>
        </>
      )}
    </div>
  );
}
