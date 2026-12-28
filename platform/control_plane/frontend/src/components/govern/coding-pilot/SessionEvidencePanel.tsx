import { useEffect, useState } from 'react';
import { codingPilotApi, type KiroProfilePolicy, type PilotSession } from '../../../api/codingPilot';
import { Button } from '../../ui/button';
import { FailureNotice, Panel } from './CodingPilotViews';
import { describeFailure, type Failure, type Read } from './codingPilotModel';
import { KiroPolicyView } from './KiroPolicyView';

const EVIDENCE_SOURCES = {
  events: 'Session events',
  gateway_usage: 'Model usage',
  gateway_decisions: 'Gateway decisions',
};

export function evidenceCoverage(evidence: Record<string, unknown>): string[] {
  if (evidence.complete === true) return [];
  const coverage = evidence.coverage;
  if (!coverage || typeof coverage !== 'object') return ['See the JSON for source details.'];
  const messages = Object.entries(EVIDENCE_SOURCES).flatMap(([key, label]) => {
    const source = (coverage as Record<string, unknown>)[key];
    if (!source || typeof source !== 'object' || !('state' in source) || typeof source.state !== 'string') return [];
    if (['complete', 'live', 'empty', 'not_applicable'].includes(source.state)) return [];
    const reason = 'reason' in source && typeof source.reason === 'string' ? source.reason : source.state;
    return [`${label} · ${reason.replaceAll('_', ' ')}`];
  });
  return messages.length ? messages : ['See the JSON for source details.'];
}

export function SessionEvidencePanel({ session, version }: { session: PilotSession; version: number }) {
  const [kiro, setKiro] = useState<Read<KiroProfilePolicy>>({ status: 'loading' });
  const [failure, setFailure] = useState<Failure | null>(null);
  const [busy, setBusy] = useState(false);
  const [exportCoverage, setExportCoverage] = useState<string[] | null>(null);
  const nativeKiro = session.harness === 'kiro-cli' || session.harness === 'kiro-ide';
  const sessionId = session.session_id;

  useEffect(() => {
    if (!nativeKiro) return;
    let active = true;
    codingPilotApi.getKiroPolicy(sessionId).then(
      data => { if (active) setKiro({ status: 'ok', data, readAt: new Date().toISOString() }); },
      cause => { if (active) setKiro({ status: 'error', failure: describeFailure(cause) }); },
    );
    return () => { active = false; };
  }, [nativeKiro, sessionId, version]);

  const download = async () => {
    setBusy(true);
    setFailure(null);
    setExportCoverage(null);
    try {
      const evidence = await codingPilotApi.getEvidence(sessionId);
      const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = `coding-session-${sessionId}.json`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setExportCoverage(evidenceCoverage(evidence));
    } catch (cause) {
      setFailure(describeFailure(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {nativeKiro && (
        <Panel title="Kiro profile policy" note="Source: Kiro Enterprise Management. Profile configuration and device observations are measured separately.">
          {kiro.status === 'loading' && <p className="text-sm text-muted-foreground">Reading profile policy…</p>}
          {kiro.status === 'error' && <FailureNotice failure={kiro.failure} />}
          {kiro.status === 'ok' && <KiroPolicyView policy={kiro.data} />}
        </Panel>
      )}
      <Panel title="Session evidence" note="Download this session's events and model usage as JSON.">
        <Button size="sm" variant="outline" type="button" disabled={busy} onClick={() => void download()}>
          {busy ? 'Preparing evidence…' : 'Download evidence'}
        </Button>
        {exportCoverage && (
          <div role="status" className="mt-2 text-sm text-muted-foreground">
            {exportCoverage.length ? (
              <>
                <p>Partial evidence downloaded.</p>
                <ul className="mt-1 list-disc pl-5">
                  {exportCoverage.map(message => <li key={message}>{message}</li>)}
                </ul>
              </>
            ) : <p>Evidence downloaded.</p>}
          </div>
        )}
        {failure && <FailureNotice failure={failure} />}
      </Panel>
    </>
  );
}
