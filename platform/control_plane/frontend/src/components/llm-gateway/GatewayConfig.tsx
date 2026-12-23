import { useEffect, useState } from 'react';
import { secureGatewayApi, type PublicIntegration, type TelemetryReadback } from '../../api/llmGateway';
import { isMeasured, unavailableResult, type SourceResult } from '../../api/secure';
import { SourceState } from '../secure/SourceState';

const ISSUE: Record<string, string> = {
  langfuse_otel_not_configured: 'Langfuse OTel callback is not configured',
  legacy_langfuse_callback_enabled: 'Legacy langfuse callback is on (requests would be traced twice)',
  message_logging_on: 'Message content may be logged (turn_off_message_logging is not true)',
  dynamic_callback_disabling_allowed: 'Clients or keys may switch callbacks off',
};

/** Read-only telemetry/config posture from the gateway's stored config. Edits go through a reviewed deploy. */
export default function GatewayConfig({ integration }: { integration: PublicIntegration }) {
  const [res, setRes] = useState<SourceResult<TelemetryReadback> | null>(null);
  useEffect(() => {
    secureGatewayApi.telemetry(integration.id).then(setRes)
      .catch(() => setRes(unavailableResult('ssm', integration.region, 'request_failed')));
  }, [integration.id, integration.region]);
  if (!res) return <p className="text-sm text-slate-500">Reading gateway config…</p>;
  return (
    <SourceState title="Telemetry configuration" state={res.state} source={res.source}>
      {isMeasured(res) && (
        <div className="space-y-2 text-sm" data-testid="gateway-telemetry">
          <p>Config revision: desired {res.data.desired_revision ?? 'unknown'} · observed {res.data.observed_revision ?? 'unknown'} · rollout {res.data.rollout_state}</p>
          <p>Callbacks: {res.data.callbacks.join(', ') || 'none'}</p>
          <p>Langfuse project: {res.data.langfuse_project_id ?? 'not bound'}</p>
          {res.data.compliant
            ? <p className="text-emerald-700">Declared settings are metadata-only with mandatory callbacks.</p>
            : <ul className="list-disc pl-5 text-amber-800">{res.data.issues.map((i) => <li key={i}>{ISSUE[i] ?? i}</li>)}</ul>}
          <p className="text-xs text-slate-500">
            Declared is not delivered: trace delivery stays unverified until an end-to-end canary links a request to a Langfuse observation.
          </p>
        </div>
      )}
    </SourceState>
  );
}
