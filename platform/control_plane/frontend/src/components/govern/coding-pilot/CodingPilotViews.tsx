/** Presentational views for the Agentic Coding pilot. No fetching here. */
import type { ReactNode } from 'react';
import type { Enrollment, PilotDevice, PilotEvent, PilotSession } from '../../../api/codingPilot';
import { Button } from '../../ui/button';
import {
  formatTime, policyMatch, reported, revokeEvidence, sessionRevoke,
  type Failure, type Read, type RevokeState,
} from './codingPilotModel';

export function Panel({ title, note, children }: { title: string; note?: string; children: ReactNode }) {
  return (
    <section className="bg-white/80 backdrop-blur-sm rounded-xl border border-slate-200/60 shadow-sm p-5" aria-label={title}>
      <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
      {note && <p className="text-xs text-slate-500 mt-0.5">{note}</p>}
      <div className="mt-3">{children}</div>
    </section>
  );
}

export function FailureNotice({ failure }: { failure: Failure }) {
  return (
    <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2">
      <div className="text-sm font-medium text-rose-700">{failure.title}</div>
      <div className="text-xs text-rose-600 mt-0.5 break-words">{failure.message}</div>
    </div>
  );
}

/** Loading, failure and empty are three different statements; only a successful read can be empty. */
function ReadBody<T>({ read, empty, children }: { read: Read<T[]>; empty: string; children: (items: T[]) => ReactNode }) {
  if (read.status === 'loading') return <p className="text-sm text-slate-500" role="status">Loading…</p>;
  if (read.status === 'error') return <FailureNotice failure={read.failure} />;
  return (
    <>
      {read.data.length === 0 ? <p className="text-sm text-slate-500">{empty}</p> : children(read.data)}
      <p className="text-[10px] text-slate-400 mt-2">Read from the control plane at {formatTime(read.readAt)}</p>
    </>
  );
}

const TH = 'text-left text-xs font-medium text-slate-500 py-2 pr-4 whitespace-nowrap';
const TD = 'text-sm text-slate-700 py-2 pr-4 align-top';

export function EnrollmentView({ name, onName, onSubmit, busy, enrollment, failure, onDismiss }: {
  name: string;
  onName: (value: string) => void;
  onSubmit: () => void;
  busy: boolean;
  enrollment: Enrollment | null;
  failure: Failure | null;
  onDismiss: () => void;
}) {
  return (
    <Panel title="Enroll a device" note="Creates a one-time code tied to your login. The server decides its lifetime.">
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={e => { e.preventDefault(); onSubmit(); }}
      >
        <label className="text-xs text-slate-500">
          Device name
          <input
            value={name}
            onChange={e => onName(e.target.value)}
            maxLength={80}
            className="block mt-1 w-64 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-sm text-slate-900"
          />
        </label>
        <Button type="submit" size="lg" disabled={busy || !name.trim()}>
          {busy ? 'Creating…' : 'Create enrollment code'}
        </Button>
      </form>
      {failure && <div className="mt-3"><FailureNotice failure={failure} /></div>}
      {enrollment && (
        <div className="mt-3 rounded-lg border border-blue-200 bg-blue-50 px-3 py-2">
          <div className="text-xs text-slate-600">Enter this code in the pilot connector on the device. It is not stored by this page.</div>
          <code className="block text-lg font-semibold text-slate-900 mt-1 break-all">{enrollment.code}</code>
          <div className="text-xs text-slate-600 mt-1">Expires {formatTime(enrollment.expires_at)}</div>
          <Button variant="outline" size="sm" className="mt-2" onClick={onDismiss}>Hide code</Button>
        </div>
      )}
    </Panel>
  );
}

export function DevicesView({ read }: { read: Read<PilotDevice[]> }) {
  return (
    <Panel title="Connected devices" note="Harness versions, applied policy and last seen are reported by each device, not verified here.">
      <ReadBody read={read} empty="No devices are enrolled.">
        {devices => (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead><tr className="border-b border-slate-200">
                <th className={TH}>Device</th><th className={TH}>Status</th><th className={TH}>Harnesses</th>
                <th className={TH}>Applied policy</th><th className={TH}>Last seen</th>
              </tr></thead>
              <tbody>
                {devices.map(d => (
                  <tr key={d.device_id} className="border-b border-slate-100">
                    <td className={TD}>{d.device_name || d.device_id}<div className="text-[10px] text-slate-400 font-mono">{d.device_id}</div></td>
                    <td className={TD}>{reported(d.status)}</td>
                    <td className={TD}>
                      {d.harnesses?.length
                        ? d.harnesses.map(h => <div key={h.harness}>{h.harness} {h.version ?? ''}</div>)
                        : 'Not reported'}
                    </td>
                    <td className={TD}>{reported(d.applied_policy_version)}</td>
                    <td className={TD}>{formatTime(d.last_seen_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </ReadBody>
    </Panel>
  );
}

export function SessionsView({ read, selectedId, onSelect }: {
  read: Read<PilotSession[]>;
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <Panel title="Sessions">
      <ReadBody read={read} empty="No sessions have been started.">
        {sessions => (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead><tr className="border-b border-slate-200">
                <th className={TH}>Session</th><th className={TH}>Harness</th><th className={TH}>State</th>
                <th className={TH}>Policy</th><th className={TH}>Started</th>
              </tr></thead>
              <tbody>
                {sessions.map(s => (
                  <tr key={s.session_id} className={`border-b border-slate-100 ${selectedId === s.session_id ? 'bg-slate-100' : ''}`}>
                    <td className={TD}>
                      <button
                        type="button"
                        className="font-mono text-xs text-blue-600 hover:text-blue-800"
                        aria-pressed={selectedId === s.session_id}
                        onClick={() => onSelect(s.session_id)}
                      >
                        {s.session_id}
                      </button>
                    </td>
                    <td className={TD}>{reported(s.harness)} {s.version ?? ''}</td>
                    <td className={TD}>{reported(s.state ?? s.revoke_state)}</td>
                    <td className={TD}>{reported(s.policy_version)}</td>
                    <td className={TD}>{formatTime(s.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </ReadBody>
    </Panel>
  );
}

const REVOKE_TEXT: Record<RevokeState, { label: string; detail: string; tone: string }> = {
  none: { label: 'No revoke requested', detail: '', tone: 'text-slate-700' },
  pending: { label: 'Revoke pending', detail: 'The gateway has not confirmed it. The credential may still work.', tone: 'text-amber-700' },
  confirmed: { label: 'Revoke confirmed', detail: 'The control plane reports that the gateway confirmed it. In-flight streams are not covered.', tone: 'text-emerald-700' },
  failed: { label: 'Revoke failed', detail: 'Treat the credential as still active. Retry the revoke.', tone: 'text-rose-700' },
  unknown: { label: 'Revoke state not recognised', detail: 'Not confirmed. Treat the credential as still active.', tone: 'text-rose-700' },
};

export function SessionDetailView({ session, device, events, posted, revoking, revokeFailure, onRevoke, onMore, moreFailure }: {
  session: PilotSession;
  device?: PilotDevice;
  events: Read<{ items: PilotEvent[]; next_cursor?: string }>;
  posted?: string;
  revoking: boolean;
  revokeFailure: Failure | null;
  onRevoke: () => void;
  onMore: () => void;
  moreFailure: Failure | null;
}) {
  const revoke = sessionRevoke(session, posted);
  const text = REVOKE_TEXT[revoke.state];
  const match = policyMatch(session.policy_version, device?.applied_policy_version);
  const evidence = events.status === 'ok' ? revokeEvidence(events.data.items) : [];
  const listRead: Read<PilotEvent[]> =
    events.status === 'ok' ? { status: 'ok', data: events.data.items, readAt: events.readAt } : events;

  return (
    <div className="space-y-4">
      <Panel title="Effective policy evidence" note="What the server bound to this session, beside what the device says it applied.">
        <dl className="grid sm:grid-cols-3 gap-3 text-sm">
          <div><dt className="text-xs text-slate-500">Session policy (server)</dt><dd className="text-slate-900">{reported(session.policy_version)}</dd></div>
          <div><dt className="text-xs text-slate-500">Model route (server)</dt><dd className="text-slate-900 break-all">{reported(session.model_route)}</dd></div>
          <div>
            <dt className="text-xs text-slate-500">Applied policy (device-reported)</dt>
            <dd className="text-slate-900">{reported(device?.applied_policy_version)}</dd>
            <dd className={`text-[10px] ${match === 'differs' ? 'text-rose-600 font-medium' : 'text-slate-500'}`}>
              {match === 'matches' ? 'Same version as the session'
                : match === 'differs' ? 'Differs from the session policy'
                : 'Cannot be compared'}
            </dd>
          </div>
        </dl>
      </Panel>

      <Panel title="Revoke">
        <div role="status">
          <div className={`text-sm font-semibold ${text.tone}`}>{text.label}{revoke.state === 'unknown' ? `: ${revoke.raw}` : ''}</div>
          {text.detail && <div className="text-xs text-slate-500 mt-0.5">{text.detail}</div>}
        </div>
        {revoke.state !== 'confirmed' && (
          <Button variant="destructive" size="sm" className="mt-2" disabled={revoking} onClick={onRevoke}>
            {revoking ? 'Requesting…' : revoke.state === 'none' ? 'Revoke session' : 'Retry revoke'}
          </Button>
        )}
        {revokeFailure && <div className="mt-2"><FailureNotice failure={revokeFailure} /></div>}
        {revoke.state !== 'none' && events.status === 'ok' && (
          <div className="mt-3">
            <div className="text-xs font-medium text-slate-500">Revoke records, and denials after them, in the loaded events</div>
            {evidence.length === 0
              ? <p className="text-sm text-slate-500">None recorded. A denied request after the revoke has not been observed here.</p>
              : <EventList events={evidence} />}
          </div>
        )}
        {revoke.state !== 'none' && events.status === 'error' && (
          <p className="text-xs text-rose-600 mt-2">Evidence could not be read, so no proof is shown.</p>
        )}
      </Panel>

      <Panel title="Session events" note="Each event shows the source that observed it and when.">
        <ReadBody read={listRead} empty="No events are recorded for this session.">
          {items => <EventList events={items} />}
        </ReadBody>
        {events.status === 'ok' && events.data.next_cursor && (
          <Button variant="outline" size="sm" className="mt-2" onClick={onMore}>Load more events</Button>
        )}
        {moreFailure && <div className="mt-2"><FailureNotice failure={moreFailure} /></div>}
      </Panel>
    </div>
  );
}

function EventList({ events }: { events: PilotEvent[] }) {
  return (
    <ol className="divide-y divide-slate-100">
      {events.map((e, i) => (
        <li key={e.event_id ?? i} className="py-2">
          <div className="text-sm text-slate-800">
            {reported(e.type)}
            {e.decision && <span className={`ml-2 text-xs font-semibold ${/^den/i.test(e.decision) ? 'text-rose-600' : 'text-emerald-600'}`}>{e.decision}</span>}
          </div>
          <div className="text-xs text-slate-500">Source: {reported(e.source)} · Observed: {formatTime(e.observed_at)}</div>
          <div className="text-[10px] text-slate-400 break-all">
            Request ID: {reported(e.request_id)} · Policy: {reported(e.policy_version)}
          </div>
          {typeof e.detail === 'string' && <div className="text-xs text-slate-600 mt-0.5 break-words">{e.detail}</div>}
        </li>
      ))}
    </ol>
  );
}
