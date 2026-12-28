/** Presentational views for the Agentic Coding pilot. No fetching here. */
import { useState, type ReactNode } from 'react';
import type { Enrollment, PilotDevice, PilotEvent, PilotSession } from '../../../api/codingPilot';
import { Button, buttonVariants } from '../../ui/button';
import {
  formatTime, policyMatch, reported,
  type Failure, type Read,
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
export function ReadBody<T>({ read, empty, children }: { read: Read<T[]>; empty: string; children: (items: T[]) => ReactNode }) {
  if (read.status === 'loading') return <p className="text-sm text-slate-500" role="status">Loading…</p>;
  if (read.status === 'error') return <FailureNotice failure={read.failure} />;
  return (
    <>
      {read.data.length === 0 ? <p className="text-sm text-slate-500">{empty}</p> : children(read.data)}
      <p className="text-[10px] text-slate-400 mt-2">Read from the control plane at {formatTime(read.readAt)}</p>
    </>
  );
}

export const TH = 'text-left text-xs font-medium text-slate-500 py-2 pr-4 whitespace-nowrap';
export const TD = 'text-sm text-slate-700 py-2 pr-4 align-top';

function EnrollmentCode({ enrollment, onDismiss }: { enrollment: Enrollment; onDismiss: () => void }) {
  const [visible, setVisible] = useState(false);
  const [copyStatus, setCopyStatus] = useState('');

  async function copyCode() {
    try {
      await navigator.clipboard.writeText(enrollment.code);
      setCopyStatus('Code copied.');
    } catch {
      setVisible(true);
      setCopyStatus('Select and copy the code shown below.');
    }
  }

  return (
    <div className="mt-3 rounded-lg border border-blue-200 bg-blue-50 px-3 py-2">
      <p className="text-xs text-slate-600">In the Kiro demo workspace, choose <strong>CK Gateway: Connect Kiro</strong> and paste the code.</p>
      <p className="mt-1 text-xs text-slate-600">Expires {formatTime(enrollment.expires_at)}</p>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <Button size="sm" onClick={() => void copyCode()}>Copy code</Button>
        <Button size="sm" variant="ghost" onClick={() => setVisible(value => !value)}>
          {visible ? 'Mask code' : 'Show code'}
        </Button>
        <Button size="sm" variant="ghost" onClick={onDismiss}>Dismiss</Button>
      </div>
      {copyStatus && <p role="status" className="mt-1 text-xs text-slate-700">{copyStatus}</p>}
      {visible && <code className="mt-1 block break-all text-sm font-semibold text-slate-900">{enrollment.code}</code>}
    </div>
  );
}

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
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <a className={buttonVariants({ variant: 'outline', size: 'sm' })} href="/downloads/ck-kiro.vsix" download>
          Download CK Gateway for Kiro
        </a>
        <a className={buttonVariants({ variant: 'outline', size: 'sm' })} href="kiro://cloudkinetics.ck-kiro/workspace">
          Open Kiro demo workspace
        </a>
      </div>
      <p className="mb-3 text-xs text-slate-600">In Kiro Extensions, use <strong>Install from VSIX…</strong> once before opening the demo workspace.</p>
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={e => { e.preventDefault(); onSubmit(); }}
      >
        <label className="text-xs text-slate-500">
          Device name
          <input
            value={name}
            onChange={e => onName(e.target.value)}
            maxLength={64}
            className="block mt-1 w-64 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-sm text-slate-900"
          />
        </label>
        <Button type="submit" size="lg" disabled={busy || !name.trim()}>
          {busy ? 'Creating…' : 'Create enrollment code'}
        </Button>
      </form>
      {failure && <div className="mt-3"><FailureNotice failure={failure} /></div>}
      {enrollment && <EnrollmentCode key={enrollment.code} enrollment={enrollment} onDismiss={onDismiss} />}
    </Panel>
  );
}

export function DevicesView({ read, onRevoke, revoking }: {
  read: Read<PilotDevice[]>;
  onRevoke?: (id: string) => void;
  revoking?: string | null;
}) {
  return (
    <Panel title="Connected devices" note="Harness versions, applied policy and last seen are reported by each device, not verified here.">
      <ReadBody read={read} empty="No devices are enrolled.">
        {devices => (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead><tr className="border-b border-slate-200">
                <th className={TH}>Device</th><th className={TH}>Credential expires</th><th className={TH}>Harnesses</th>
                <th className={TH}>Configured revision</th><th className={TH}>Last seen</th>
                {onRevoke && <th className={TH}>Access</th>}
              </tr></thead>
              <tbody>
                {devices.map(d => (
                  <tr key={d.device_id} className="border-b border-slate-100">
                    <td className={TD}>{d.device_name || d.device_id}<div className="text-[10px] text-slate-400 font-mono">{d.device_id}</div></td>
                    <td className={TD}>{d.token_revoked_at ? `Revoked ${formatTime(d.token_revoked_at)}` : formatTime(d.expires_at)}</td>
                    <td className={TD}>
                      {d.harnesses?.length
                        ? d.harnesses.map(h => <div key={h.harness}>{h.harness} {h.version ?? ''}</div>)
                        : 'Not reported'}
                    </td>
                    <td className={TD}>{reported(d.applied_policy_version)}</td>
                    <td className={TD}>{formatTime(d.last_seen_at ?? undefined)}</td>
                    {onRevoke && (
                      <td className={TD}>
                        <Button size="sm" variant="outline" disabled={Boolean(revoking)}
                          onClick={() => onRevoke(d.device_id)}>
                          {revoking === d.device_id ? 'Revoking…' : d.token_revoked_at ? 'Retry session revokes' : 'Revoke device'}
                        </Button>
                      </td>
                    )}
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
                    <td className={TD}>{reported(s.state)}</td>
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

export function SessionDetailView({ session, device, events, onMore, moreFailure, children }: {
  session: PilotSession;
  device?: PilotDevice;
  events: Read<{ items: PilotEvent[]; next_cursor?: string }>;
  onMore: () => void;
  moreFailure: Failure | null;
  /** Revoke, usage and approval panels. */
  children?: ReactNode;
}) {
  const match = policyMatch(session.policy_version ?? undefined, device?.applied_policy_version ?? undefined);
  const listRead: Read<PilotEvent[]> =
    events.status === 'ok' ? { status: 'ok', data: events.data.items, readAt: events.readAt } : events;

  return (
    <div className="space-y-4">
      <Panel title="Policy evidence" note="Server assignment and the configuration revision reported by the connector.">
        <dl className="grid sm:grid-cols-4 gap-3 text-sm">
          <div><dt className="text-xs text-slate-500">Session owner</dt><dd className="text-slate-900 break-all">{reported(session.owner)}</dd></div>
          <div><dt className="text-xs text-slate-500">Session policy (server)</dt><dd className="text-slate-900">{session.policy_id ? `${session.policy_id} ` : ''}{reported(session.policy_version)}</dd></div>
          <div>
            <dt className="text-xs text-slate-500">Model route (server)</dt>
            <dd className="text-slate-900 break-all">{session.model_route === 'native' ? 'Kiro native' : reported(session.model_route)}</dd>
          </div>
          <div>
            <dt className="text-xs text-slate-500">Configured revision (device-reported)</dt>
            <dd className="text-slate-900">{reported(device?.applied_policy_version)}</dd>
            <dd className={`text-[10px] ${match === 'differs' ? 'text-rose-600 font-medium' : 'text-slate-500'}`}>
              {match === 'matches' ? 'Same version as the session'
                : match === 'differs' ? 'Differs from the session policy'
                : 'Cannot be compared'}
            </dd>
          </div>
        </dl>
      </Panel>

      {children}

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

const DECISION_TONE: Record<string, string> = {
  allowed: 'text-emerald-600', approved: 'text-emerald-600',
  denied: 'text-rose-600', failed: 'text-rose-600',
  approval_required: 'text-amber-600',
};

export function EventList({ events }: { events: PilotEvent[] }) {
  return (
    <ol className="divide-y divide-slate-100">
      {events.map((e, i) => {
        const data = e.data ?? {};
        const outcome = data.decision ?? data.state;
        const draft = data.pr_url && /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/[1-9]\d*$/.test(data.pr_url)
          ? data.pr_url : null;
        const facts = [
          data.tool && `Tool: ${data.tool}`,
          data.model && `Model: ${data.model}`,
          data.reason && `Reason: ${data.reason}`,
          data.http_status !== undefined && `HTTP ${data.http_status}`,
        ].filter(Boolean);
        return (
          <li key={e.event_id ?? i} className="py-2">
            <div className="text-sm text-slate-800">
              {reported(e.type)}
              {outcome && <span className={`ml-2 text-xs font-semibold ${DECISION_TONE[outcome] ?? 'text-slate-600'}`}>{outcome}</span>}
            </div>
            {facts.length > 0 && <div className="text-xs text-slate-600 break-words">{facts.join(' · ')}</div>}
            {draft && (
              <div className="text-xs">
                <a className="text-blue-700 underline" href={draft} target="_blank" rel="noreferrer">
                  Draft pull request {data.pr_number ? `#${data.pr_number}` : ''}
                </a>
                {data.commit_sha && <span className="ml-2 font-mono">{data.commit_sha.slice(0, 12)}</span>}
              </div>
            )}
            <div className="text-xs text-slate-500">Source: {reported(e.source)} · Observed: {formatTime(e.observed_at)}</div>
            <div className="text-[10px] text-slate-400 break-all">
              Request ID: {reported(e.request_id)} · Policy: {reported(e.policy_version)}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
