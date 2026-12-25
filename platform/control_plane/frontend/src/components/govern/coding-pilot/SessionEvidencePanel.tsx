import { useEffect, useState } from 'react';
import { codingPilotApi, type KiroProfilePolicy, type PilotSession } from '../../../api/codingPilot';
import { Button } from '../../ui/button';
import { FailureNotice, Panel } from './CodingPilotViews';
import { describeFailure, formatTime, type Failure, type Read } from './codingPilotModel';

export function SessionEvidencePanel({ session, version }: { session: PilotSession; version: number }) {
  const [kiro, setKiro] = useState<Read<KiroProfilePolicy>>({ status: 'loading' });
  const [failure, setFailure] = useState<Failure | null>(null);
  const [busy, setBusy] = useState(false);
  const nativeKiro = session.harness === 'kiro-cli';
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
    try {
      const evidence = await codingPilotApi.getEvidence(sessionId);
      const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = `coding-session-${sessionId}.json`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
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
          {kiro.status === 'ok' && (
            <p className="text-sm">
              {kiro.data.state === 'observed'
                ? `Vendor reports enforcing revision ${kiro.data.enforcing_revision} in ${kiro.data.region}.`
                : (kiro.data.reason ?? kiro.data.state).replaceAll('_', ' ')}
              {kiro.data.observed_at && <span className="ml-2 text-muted-foreground">{formatTime(kiro.data.observed_at)}</span>}
            </p>
          )}
        </Panel>
      )}
      <Panel title="Session evidence" note="Download enrollment, session, tool and observed model events as JSON. The export reports gateway coverage and pagination.">
        <Button size="sm" variant="outline" type="button" disabled={busy} onClick={() => void download()}>
          {busy ? 'Preparing evidence…' : 'Download evidence'}
        </Button>
        {failure && <FailureNotice failure={failure} />}
      </Panel>
    </>
  );
}
