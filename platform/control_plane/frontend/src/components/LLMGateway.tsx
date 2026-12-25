import { useState, useEffect, useRef } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { GATEWAY_TABS, secureGatewayApi, tabFromPath, type GatewayTab, type PublicIntegration } from '../api/llmGateway';
import { isMeasured } from '../api/secure';
import { useSecureIntegration } from '../hooks/useSecureIntegration';
import IntegrationSelector from './secure/IntegrationSelector';
import { SourceState } from './secure/SourceState';
import VirtualKeys from './llm-gateway/VirtualKeys';
import ModelCatalog from './llm-gateway/ModelCatalog';
import SpendDashboard from './llm-gateway/SpendDashboard';
import GatewayConfig from './llm-gateway/GatewayConfig';
import Playground from './llm-gateway/Playground';
import { deploymentsApi, deployErrorMessage, submissionKey, type SubmissionKey, type DeployApprovalPending } from '../api/client';
import ApprovalPendingNotice from './deployments/ApprovalPendingNotice';
import UnregisteredGateways from './secure/UnregisteredGateways';
import { unregisteredGateways } from './secure/unregistered';
import VendorConsoles from './secure/VendorConsoles';
import { bedrockReferenceProblem } from './guardrails/guardrailIdentity';
import type { Deployment } from '../types';
import { useCallerRole } from './govern/useCallerRole';
import { ROLE } from './govern/rbacGate';

// Cross-region inference profile IDs (us.*) — AWS auto-routes across
// us-east-1/us-east-2/us-west-2 for higher throughput + automatic failover.
// Strongly preferred over bare model IDs for production gateways.
//
// Claude haiku-4-5 listed first because it's the FSI Foundry foundations
// default — adding it here ensures Foundry use cases routed through the
// gateway resolve their model by name.
const DEFAULT_MODELS = [
  'us.anthropic.claude-haiku-4-5-20251001-v1:0',
  'us.anthropic.claude-3-5-sonnet-20241022-v2:0',
  'us.anthropic.claude-3-5-haiku-20241022-v1:0',
  'us.anthropic.claude-3-opus-20240229-v1:0',
  'us.amazon.nova-pro-v1:0',
  'us.amazon.nova-lite-v1:0',
];

// CK screens for the LLM Gateway, per registry binding. The embedded LiteLLM admin UI is
// gone: it ran on a shared proxy_admin session minted from the master key at the edge.
// Every tab reads ONE selected binding through the backend; an ADMIN can still open the
// LiteLLM console in a new tab and sign in there personally.

const TAB_LABEL: Record<GatewayTab, string> = {
  overview: 'Overview', models: 'Models', keys: 'Virtual keys', spend: 'Usage', config: 'Telemetry', playground: 'Playground',
};

function Overview({ integration }: { integration: PublicIntegration }) {
  const caps = Object.entries(integration.capabilities).sort(([a], [b]) => a.localeCompare(b));
  return (
    <div className="space-y-3 text-sm" data-testid="gateway-overview">
      <p>Endpoint: <span className="font-mono">{integration.gateway_endpoint}</span> · {integration.region}</p>
      <p>Langfuse: {integration.langfuse_configured ? `project ${integration.langfuse_project_id}` : 'not bound'}</p>
      <p>Config revision: desired {integration.desired_revision ?? 'unknown'} · observed {integration.observed_revision ?? 'unknown'} · {integration.rollout_state}</p>
      <p>Last verified: {integration.verified_at ?? 'never'}</p>
      {caps.length === 0 ? <p className="text-slate-500">No capability probe has been recorded for this binding.</p> : (
        <ul className="grid grid-cols-1 md:grid-cols-2 gap-1">
          {caps.map(([name, state]) => <li key={name} className="text-xs"><span className="font-mono">{name}</span>: {state.replace('_', ' ')}</li>)}
        </ul>
      )}
    </div>
  );
}

export default function LLMGateway(_props?: { initialTab?: string }) {
  const navigate = useNavigate();
  const location = useLocation();
  const { result, list, selected, select, loading } = useSecureIntegration();
  const [tab, setTab] = useState<GatewayTab>(() => tabFromPath(location.pathname));
  const [servedModels, setServedModels] = useState<{ id: string; models: string[] } | null>(null);
  const { roleLevel } = useCallerRole();
  const isAdmin = roleLevel !== null && roleLevel >= ROLE.ADMIN;
  const canWrite = roleLevel !== null && roleLevel >= ROLE.OPERATOR;
  // Gateway deployments, registered or not. null = not read yet, 'failed' = could not be read.
  const [deployed, setDeployed] = useState<Deployment[] | 'failed' | null>(null);
  useEffect(() => { deploymentsApi.list(undefined, 'llm-gateway').then(setDeployed, () => setDeployed('failed')); }, []);

  // Deploy form state — restored from the historical GatewayOverview.tsx
  // (git b7f1362a rewrote LLMGateway.tsx into an iframe-only page and
  // dropped this form; ported back so the empty state can actually kick
  // off a deploy without dropping to CLI).
  // No master key field: the backend generates it straight into Secrets Manager, so the
  // browser never holds it.
  const [showForm, setShowForm] = useState(false);
  const [region, setRegion] = useState('us-east-1');
  const [guardrailId, setGuardrailId] = useState('');
  const [guardrailVersion, setGuardrailVersion] = useState('');
  const [langfuseHost, setLangfuseHost] = useState('');
  const [models, setModels] = useState<string[]>(DEFAULT_MODELS);
  const [deploying, setDeploying] = useState(false);
  const [deployError, setDeployError] = useState<string | null>(null);
  const [deployPending, setDeployPending] = useState<DeployApprovalPending | null>(null);
  // Same key for a retry of the same command, new key for a changed one (`submissionKey`).
  const lastSubmission = useRef<SubmissionKey | null>(null);

  const selectedId = selected?.id;
  useEffect(() => {
    if (!selectedId) return;
    secureGatewayApi.listModels(selectedId)
      .then((r) => setServedModels({ id: selectedId, models: isMeasured(r) ? r.data.filter((m) => m.state === 'available').map((m) => m.model) : [] }))
      .catch(() => setServedModels({ id: selectedId, models: [] }));
  }, [selectedId]);

  const toggleModel = (m: string) =>
    setModels((prev) => (prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]));

  const handleDeploy = async () => {
    setDeployError(null);
    setDeploying(true);
    try {
      const parameters: Record<string, unknown> = {
        project_name: 'llm-gateway',
        aws_region: region,
        environment: 'dev',
        enabled_models: models,
      };
      if (guardrailId.trim()) {
        parameters.attach_guardrail_id = guardrailId.trim();
        // A published numeric version only (Secure T07); the template refuses DRAFT.
        parameters.attach_guardrail_version = guardrailVersion;
      }
      if (langfuseHost) parameters.langfuse_host = langfuseHost;
      const body = {
        deployment_name: 'llm-gateway',
        template_id: 'llm-gateway',
        iac_type: 'terraform',
        aws_region: region,
        parameters,
      };
      const sk = submissionKey(lastSubmission.current, body);
      lastSubmission.current = sk;
      const outcome = await deploymentsApi.submit(body, sk.key);
      // Secure T04: approval required -> a notice, not a failure, and no navigation.
      if (outcome.kind === 'pending_approval') { lastSubmission.current = null; setDeployPending(outcome.pending); return; }
      navigate(`/deployments/${outcome.deployment.deployment_id}`);
    } catch (err) {
      setDeployError(deployErrorMessage(err, 'Deployment failed'));
    } finally {
      setDeploying(false);
    }
  };

  const guardrailProblem = bedrockReferenceProblem(guardrailId, guardrailVersion);
  const registryMeasured = isMeasured(result);
  const unregistered = Array.isArray(deployed) ? unregisteredGateways(deployed, list) : [];
  const showDeploy = !loading && registryMeasured && list.length === 0;

  return (
    <div className="min-h-[calc(100vh-4rem)] relative">
      <div className="relative max-w-7xl mx-auto px-6 py-10">
        {/* Header */}
        <div className="mb-6 animate-fade-in">
          <Link to="/secure" className="text-sm text-slate-400 hover:text-slate-600 transition-colors font-medium">
            &larr; Back to Secure
          </Link>
          <h1 className="text-3xl font-semibold text-slate-900 tracking-tight mt-3">LLM Gateway</h1>
          <p className="text-slate-500 mt-2 max-w-2xl">
            One chokepoint for every model call. LiteLLM proxy on ECS Fargate — virtual keys, budgets,
            Bedrock Guardrails, and full audit on every request.
          </p>
        </div>

        {loading || (showDeploy && deployed === null) ? (
          <div className="card">
            <div className="flex items-center gap-3">
              <div className="w-5 h-5 border-2 border-slate-300 border-t-slate-600 rounded-full animate-spin"></div>
              <p className="text-sm text-slate-500">Checking for LLM Gateway deployment…</p>
            </div>
          </div>
        ) : !registryMeasured && result ? (
          // Registry not configured or unreadable: say so. This is not "no gateway".
          <SourceState title="Gateway registry" state={result.state} source={result.source} />
        ) : !showDeploy ? (
          <>
            <div className="card border-slate-200 bg-slate-50/40 mb-6">
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <IntegrationSelector list={list} selectedId={selected?.id ?? null} onSelect={select} />
                  {!selected && <p className="text-sm text-slate-500 mt-2">Choose the gateway to manage. Nothing is selected for you.</p>}
                </div>
              </div>
              <p className="text-xs text-slate-500 mt-2">
                These are CK screens. {isAdmin ? "LiteLLM's own website is listed below." : "LiteLLM's own website is for administrators, who sign in there with their own account."}
              </p>
            </div>

            {selected && (
              <div className="card border-slate-200" data-testid="gateway-tabs">
                <div role="tablist" className="flex gap-1 border-b border-slate-200 mb-4">
                  {GATEWAY_TABS.map((t) => (
                    <button key={t} type="button" role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
                      className={`px-3 py-2 text-sm ${tab === t ? 'border-b-2 border-slate-800 font-medium text-slate-900' : 'text-slate-500'}`}>
                      {TAB_LABEL[t]}
                    </button>
                  ))}
                </div>
                {/* key={selected.id}: switching gateway remounts the tab, so no state crosses bindings. */}
                <div key={selected.id}>
                  {tab === 'overview' && <Overview integration={selected} />}
                  {tab === 'models' && <ModelCatalog integration={selected} />}
                  {tab === 'keys' && <VirtualKeys integration={selected} canWrite={canWrite} />}
                  {tab === 'spend' && <SpendDashboard integration={selected} />}
                  {tab === 'config' && <GatewayConfig integration={selected} />}
                  {tab === 'playground' && <Playground integration={selected} models={servedModels?.id === selected.id ? servedModels.models : []} />}
                </div>
              </div>
            )}
          </>
        ) : unregistered.length > 0 ? null : (
          <div className="card border-slate-200 bg-slate-50/50">
            {deployed === 'failed' && (
              <p role="alert" className="text-sm text-amber-900 mb-3">The deployments could not be read, so a gateway may already be running. Check Deployments before you deploy one.</p>
            )}
            <div className="flex items-start gap-4">
              <div className="w-10 h-10 rounded-xl bg-rose-100 flex items-center justify-center flex-shrink-0">
                <svg className="w-5 h-5 text-rose-500" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M3.75 13.5l10.5-11.25L12 10.5h8.25L9.75 21.75 12 13.5H3.75z" />
                </svg>
              </div>
              <div className="flex-1 min-w-0">
                <h3 className="text-base font-semibold text-slate-900 mb-1">No LLM Gateway Registered</h3>
                <p className="text-sm text-slate-500">
                  Deploy LiteLLM in front of Bedrock so every agent request flows through one chokepoint — virtual keys,
                  budgets, guardrails, and audit. One gateway per account/region.
                </p>

                {!showForm ? (
                  <button
                    onClick={() => setShowForm(true)}
                    className="inline-flex items-center gap-2 mt-3 px-5 py-2.5 bg-rose-600 hover:bg-rose-700 text-white text-sm font-medium rounded-lg transition-colors"
                  >
                    Deploy Gateway
                    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                      <path strokeLinecap="round" strokeLinejoin="round" d="M13 7l5 5m0 0l-5 5m5-5H6" />
                    </svg>
                  </button>
                ) : (
                  <div className="mt-4 p-4 bg-white border border-slate-200 rounded-xl max-w-xl space-y-3">
                    <p className="text-[11px] text-slate-400">
                      The master key is generated by the backend straight into Secrets Manager. It is never shown in the
                      browser.
                    </p>

                    <div>
                      <label className="block text-xs font-medium text-slate-600 mb-1">AWS Region</label>
                      <select
                        value={region}
                        onChange={(e) => setRegion(e.target.value)}
                        className="w-full px-3 py-2 border border-slate-200 rounded-lg text-sm"
                      >
                        <option value="us-east-1">us-east-1</option>
                        <option value="us-west-2">us-west-2</option>
                        <option value="eu-west-1">eu-west-1</option>
                        <option value="ap-southeast-1">ap-southeast-1</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-600 mb-1">
                        Bedrock guardrail ID <span className="text-slate-400 font-normal">(optional)</span>
                      </label>
                      <input
                        value={guardrailId}
                        onChange={(e) => setGuardrailId(e.target.value)}
                        className="w-full px-3 py-2 border border-slate-200 rounded-lg text-sm font-mono"
                        placeholder="AWS's ID, not the template ID (leave empty to skip)"
                        aria-label="Bedrock guardrail ID"
                      />
                      {guardrailId && (
                        <input
                          value={guardrailVersion}
                          onChange={(e) => setGuardrailVersion(e.target.value.replace(/[^0-9]/g, ''))}
                          className="w-full px-3 py-2 border border-slate-200 rounded-lg text-sm font-mono mt-2"
                          placeholder="Published version number, not DRAFT"
                          inputMode="numeric"
                          aria-label="Guardrail version"
                        />
                      )}
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-600 mb-1">
                        Attach Langfuse host <span className="text-slate-400 font-normal">(optional)</span>
                      </label>
                      <input
                        value={langfuseHost}
                        onChange={(e) => setLangfuseHost(e.target.value)}
                        className="w-full px-3 py-2 border border-slate-200 rounded-lg text-sm font-mono"
                        placeholder="https://… (from Foundation Stack)"
                      />
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-600 mb-1">Enabled models</label>
                      <div className="flex flex-wrap gap-1.5">
                        {DEFAULT_MODELS.map((m) => {
                          const on = models.includes(m);
                          return (
                            <button
                              key={m}
                              type="button"
                              onClick={() => toggleModel(m)}
                              className={`px-2.5 py-1 rounded-full text-[11px] font-mono border transition ${
                                on
                                  ? 'bg-rose-50 text-rose-700 border-rose-200'
                                  : 'bg-white text-slate-500 border-slate-200 hover:border-slate-300'
                              }`}
                            >
                              {m.replace('anthropic.', '').replace('amazon.', '')}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {deployPending && <ApprovalPendingNotice pending={deployPending} />}
                    {deployError && <p className="text-xs text-red-600">{deployError}</p>}
                    {guardrailProblem && <p role="alert" className="text-xs text-amber-900">{guardrailProblem}</p>}

                    <div className="flex gap-2 pt-1">
                      <button
                        disabled={deploying || guardrailProblem !== null}
                        onClick={handleDeploy}
                        className="flex-1 px-3 py-2 bg-rose-600 hover:bg-rose-700 disabled:opacity-50 text-white text-sm font-medium rounded-lg"
                      >
                        {deploying ? 'Submitting…' : 'Deploy Gateway'}
                      </button>
                      <button
                        onClick={() => { setShowForm(false); setDeployError(null); }}
                        className="px-3 py-2 text-sm font-medium text-slate-600 hover:text-slate-900"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
        <div className="mt-6 space-y-6">
          {registryMeasured && <UnregisteredGateways gateways={unregistered} />}
          {registryMeasured && list.length > 0 && deployed === 'failed' && (
            <p role="alert" className="text-sm text-amber-900">The deployments could not be read, so a gateway that is not registered would not be shown here.</p>
          )}
          {/* The consoles belong to deployments, not to the registry: shown in every state of this page. */}
          {isAdmin && <VendorConsoles kind="litellm" />}
        </div>
      </div>
    </div>
  );
}
