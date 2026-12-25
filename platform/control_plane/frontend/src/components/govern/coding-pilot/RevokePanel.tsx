/** Revoking a session: the operator-gated act, its progress and the records that prove it. */
import { useState } from 'react';
import { codingPilotApi, type PilotEvent, type PilotSession } from '../../../api/codingPilot';
import { Button } from '../../ui/button';
import { roleGate } from '../rbacGate';
import { EventList, FailureNotice, Panel } from './CodingPilotViews';
import { describeFailure, revokeEvidence, sessionRevoke, type Failure, type RevokeState } from './codingPilotModel';

const REVOKE_TEXT: Record<RevokeState, { label: string; detail: string; tone: string }> = {
  none: { label: 'No revoke requested', detail: '', tone: 'text-slate-700' },
  pending: { label: 'Revoke pending', detail: 'The gateway has not confirmed it. The credential may still work.', tone: 'text-amber-700' },
  confirmed: { label: 'Revoke confirmed', detail: "The control plane records the session's gateway key as revoked. In-flight streams are not covered.", tone: 'text-emerald-700' },
  failed: { label: 'Revoke failed', detail: 'Treat the credential as still active. Retry the revoke.', tone: 'text-rose-700' },
  never_issued: { label: 'Session was not issued', detail: 'Key issue failed, and the control plane holds no open key for it.', tone: 'text-slate-700' },
  unknown: { label: 'Session state not recognised', detail: 'Not confirmed. Treat the credential as still active.', tone: 'text-rose-700' },
};

/** A native-route session never had a gateway key, so a revoke cannot claim to have retired one. */
const NATIVE_CONFIRMED = {
  label: 'Session revoked',
  detail: "The control plane closed the session and its MCP access. Kiro's native model access is not issued here and is unaffected.",
  tone: 'text-emerald-700',
};

export function RevokeView({ session, events, posted, roleLevel, busy, failure, onRevoke }: {
  session: PilotSession;
  /** null when the events could not be read. */
  events: PilotEvent[] | null;
  posted?: string;
  roleLevel: number | null;
  busy: boolean;
  failure: Failure | null;
  onRevoke: () => void;
}) {
  const gate = roleGate(roleLevel, 'OPERATOR', 'Revoking a session');
  const revoke = sessionRevoke(session, posted);
  const text = revoke.state === 'confirmed' && session.model_route === 'native' ? NATIVE_CONFIRMED : REVOKE_TEXT[revoke.state];
  const open = revoke.state !== 'confirmed' && revoke.state !== 'never_issued';
  const evidence = events ? revokeEvidence(events) : [];

  return (
    <Panel title="Revoke">
      <div role="status">
        <div className={`text-sm font-semibold ${text.tone}`}>{text.label}{revoke.state === 'unknown' ? `: ${revoke.raw}` : ''}</div>
        {text.detail && <div className="text-xs text-slate-500 mt-0.5">{text.detail}</div>}
      </div>
      {open && (
        <>
          <Button variant="destructive" size="sm" className="mt-2" disabled={busy || !gate.allowed} onClick={onRevoke}>
            {busy ? 'Requesting…' : revoke.state === 'none' ? 'Revoke session' : 'Retry revoke'}
          </Button>
          {!gate.allowed && <div className="text-xs text-slate-500 mt-1">{gate.reason}</div>}
        </>
      )}
      {failure && <div className="mt-2"><FailureNotice failure={failure} /></div>}
      {revoke.state !== 'none' && events && (
        <div className="mt-3">
          <div className="text-xs font-medium text-slate-500">Revoke records, and denials after them, in the loaded events</div>
          {evidence.length === 0
            ? <p className="text-sm text-slate-500">None recorded. A denied request after the revoke has not been observed here.</p>
            : <EventList events={evidence} />}
        </div>
      )}
      {revoke.state !== 'none' && !events && (
        <p className="text-xs text-rose-600 mt-2">Evidence is not loaded, so no proof is shown.</p>
      )}
    </Panel>
  );
}

export function RevokePanel({ onPosted, onSettled, ...view }: {
  session: PilotSession;
  events: PilotEvent[] | null;
  posted?: string;
  roleLevel: number | null;
  onPosted: (state: string) => void;
  onSettled: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);

  const revoke = async () => {
    setBusy(true);
    setFailure(null);
    try {
      const { state } = await codingPilotApi.revokeSession(view.session.session_id);
      onPosted(state);
    } catch (error) {
      setFailure(describeFailure(error));
    } finally {
      setBusy(false);
      onSettled();
    }
  };

  return <RevokeView {...view} busy={busy} failure={failure} onRevoke={() => void revoke()} />;
}
