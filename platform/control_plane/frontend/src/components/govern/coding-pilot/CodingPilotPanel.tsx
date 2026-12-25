/** Devices and sessions for the Agentic Coding pilot. Every row comes from /govern/coding. */
import { useCallback, useEffect, useRef, useState } from 'react';
import { codingPilotApi, type Enrollment, type PilotDevice, type PilotEvent, type PilotSession } from '../../../api/codingPilot';
import { Button } from '../../ui/button';
import { useCallerRole } from '../useCallerRole';
import { roleGate } from '../rbacGate';
import { ApprovalsPanel } from './ApprovalsPanel';
import { RevokePanel } from './RevokePanel';
import { UsageView, useSessionUsage } from './UsagePanel';
import CodingPilotPolicies from './CodingPilotPolicies';
import { SessionEvidencePanel } from './SessionEvidencePanel';
import { describeFailure, sessionRevoke, type Failure, type Read } from './codingPilotModel';
import { DevicesView, EnrollmentView, SessionDetailView, SessionsView } from './CodingPilotViews';

type Events = { items: PilotEvent[]; next_cursor?: string };

const PENDING_POLL_MS = 5_000;

async function settle<T>(promise: Promise<T>): Promise<Read<T>> {
  try {
    return { status: 'ok', data: await promise, readAt: new Date().toISOString() };
  } catch (error) {
    return { status: 'error', failure: describeFailure(error) };
  }
}

export default function CodingPilotPanel() {
  const [devices, setDevices] = useState<Read<PilotDevice[]>>({ status: 'loading' });
  const [sessions, setSessions] = useState<Read<PilotSession[]>>({ status: 'loading' });
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [events, setEvents] = useState<Read<Events>>({ status: 'loading' });
  const [moreFailure, setMoreFailure] = useState<Failure | null>(null);

  const [name, setName] = useState('');
  const [creating, setCreating] = useState(false);
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const [enrollFailure, setEnrollFailure] = useState<Failure | null>(null);
  const [revokingDevice, setRevokingDevice] = useState<string | null>(null);
  const [deviceNotice, setDeviceNotice] = useState<{ error: boolean; message: string } | null>(null);

  const [posted, setPosted] = useState<Record<string, string>>({});
  // Bumped whenever the selected session's usage and approvals should be read again.
  const [version, setVersion] = useState(0);
  const usage = useSessionUsage(selectedId, version);
  const { roleLevel, read: roleRead } = useCallerRole();
  const callerRole = roleRead ? roleLevel : null;

  // A response for a previously selected session must not land under the current one.
  const selectedRef = useRef<string | null>(null);

  const loadLists = useCallback(async () => {
    const [d, s] = await Promise.all([settle(codingPilotApi.listDevices()), settle(codingPilotApi.listSessions())]);
    setDevices(d);
    setSessions(s);
  }, []);

  const loadEvents = useCallback(async (id: string) => {
    const read = await settle(codingPilotApi.listEvents(id));
    if (selectedRef.current !== id) return;
    setEvents(read);
    setMoreFailure(null);
  }, []);

  useEffect(() => {
    void loadLists();
  }, [loadLists]);

  const select = (id: string) => {
    selectedRef.current = id;
    setSelectedId(id);
    setEvents({ status: 'loading' });
    setMoreFailure(null);
    void loadEvents(id);
  };

  const refresh = () => {
    setVersion(v => v + 1);
    void loadLists();
    if (selectedRef.current) void loadEvents(selectedRef.current);
  };

  const session = sessions.status === 'ok' ? sessions.data.find(s => s.session_id === selectedId) : undefined;
  const device = devices.status === 'ok' ? devices.data.find(d => d.device_id === session?.device_id) : undefined;
  const pending = session ? sessionRevoke(session, posted[session.session_id]).state === 'pending' : false;
  const timeline: Read<Events> = events.status === 'ok' && usage.read.status === 'ok'
    ? {
        ...events,
        data: {
          ...events.data,
          items: [...events.data.items, ...usage.read.data.items.map((row): PilotEvent => ({
            event_id: row.attempt_id ? `model-${row.attempt_id}` : undefined,
            type: 'model_request_observed',
            source: 'litellm',
            observed_at: row.started_at ?? undefined,
            request_id: row.logical_request_id ?? undefined,
            policy_version: session?.policy_version ?? undefined,
            data: { model: row.model ?? undefined },
          }))].sort((a, b) => (a.observed_at ?? '\uffff').localeCompare(b.observed_at ?? '\uffff')),
        },
      }
    : events;

  useEffect(() => {
    if (!pending || !selectedId) return;
    const timer = setInterval(() => {
      void loadLists();
      void loadEvents(selectedId);
    }, PENDING_POLL_MS);
    return () => clearInterval(timer);
  }, [pending, selectedId, loadLists, loadEvents]);

  const enroll = async () => {
    setCreating(true);
    setEnrollment(null);
    setEnrollFailure(null);
    try {
      setEnrollment(await codingPilotApi.createEnrollment(name.trim()));
    } catch (error) {
      setEnrollFailure(describeFailure(error));
    } finally {
      setCreating(false);
    }
  };

  const revokeDevice = async (id: string) => {
    setRevokingDevice(id);
    setDeviceNotice(null);
    try {
      const { pending } = await codingPilotApi.revokeDevice(id);
      setDeviceNotice({
        error: false,
        message: pending ? 'Device revoked. Some session credentials still need gateway confirmation.' : 'Device access revoked.',
      });
    } catch (cause) {
      setDeviceNotice({ error: true, message: describeFailure(cause).message });
    } finally {
      setRevokingDevice(null);
      refresh();
    }
  };

  const loadMore = async () => {
    if (!selectedId || events.status !== 'ok' || !events.data.next_cursor) return;
    const id = selectedId;
    const before = events.data.items;
    try {
      const page = await codingPilotApi.listEvents(id, events.data.next_cursor);
      if (selectedRef.current !== id) return;
      setEvents({ status: 'ok', data: { items: [...before, ...page.items], next_cursor: page.next_cursor }, readAt: new Date().toISOString() });
      setMoreFailure(null);
    } catch (error) {
      if (selectedRef.current === id) setMoreFailure(describeFailure(error));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-slate-500 max-w-2xl">
          Connect a developer machine, publish pilot policies, and review decisions for each session.
        </p>
        <Button variant="outline" size="sm" onClick={refresh}>Refresh</Button>
      </div>

      <EnrollmentView
        name={name}
        onName={setName}
        onSubmit={enroll}
        busy={creating}
        enrollment={enrollment}
        failure={enrollFailure}
        onDismiss={() => setEnrollment(null)}
      />
      <CodingPilotPolicies roleLevel={callerRole} />
      {deviceNotice && <p role={deviceNotice.error ? 'alert' : 'status'} className="text-sm">{deviceNotice.message}</p>}
      <DevicesView read={devices} revoking={revokingDevice}
        onRevoke={roleGate(callerRole, 'OPERATOR', 'Revoking device access').allowed ? id => void revokeDevice(id) : undefined} />
      <SessionsView read={sessions} selectedId={selectedId} onSelect={select} />
      {session && (
        <SessionDetailView
          session={session}
          device={device}
          events={timeline}
          onMore={() => void loadMore()}
          moreFailure={moreFailure}
        >
          <RevokePanel
            key={`revoke-${session.session_id}`}
            session={session}
            events={events.status === 'ok' ? events.data.items : null}
            posted={posted[session.session_id]}
            roleLevel={callerRole}
            onPosted={state => setPosted(prev => ({ ...prev, [session.session_id]: state }))}
            onSettled={refresh}
          />
          <UsageView {...usage} />
          <ApprovalsPanel
            key={`approvals-${session.session_id}`}
            session={session}
            version={version}
            roleLevel={callerRole}
            onDecided={refresh}
          />
          <SessionEvidencePanel key={`evidence-${session.session_id}`} session={session} version={version} />
        </SessionDetailView>
      )}
    </div>
  );
}
