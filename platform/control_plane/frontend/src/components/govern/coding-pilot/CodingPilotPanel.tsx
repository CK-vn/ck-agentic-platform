/** Devices and sessions for the Agentic Coding pilot. Every row comes from /govern/coding. */
import { useCallback, useEffect, useRef, useState } from 'react';
import { codingPilotApi, type Enrollment, type PilotDevice, type PilotEvent, type PilotSession } from '../../../api/codingPilot';
import { Button } from '../../ui/button';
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

  const [posted, setPosted] = useState<Record<string, string>>({});
  const [revoking, setRevoking] = useState<string | null>(null);
  const [revokeFailure, setRevokeFailure] = useState<{ id: string; failure: Failure } | null>(null);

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
    void loadLists();
    if (selectedRef.current) void loadEvents(selectedRef.current);
  };

  const session = sessions.status === 'ok' ? sessions.data.find(s => s.session_id === selectedId) : undefined;
  const device = devices.status === 'ok' ? devices.data.find(d => d.device_id === session?.device_id) : undefined;
  const pending = session ? sessionRevoke(session, posted[session.session_id]).state === 'pending' : false;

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

  const revoke = async (id: string) => {
    setRevoking(id);
    setRevokeFailure(null);
    try {
      const { state } = await codingPilotApi.revokeSession(id);
      setPosted(prev => ({ ...prev, [id]: state }));
    } catch (error) {
      setRevokeFailure({ id, failure: describeFailure(error) });
    } finally {
      setRevoking(null);
      await loadLists();
      if (selectedRef.current === id) await loadEvents(id);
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
          Coding pilot: records come only from the pilot API and are not added to the figures on the other tabs.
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
      <DevicesView read={devices} />
      <SessionsView read={sessions} selectedId={selectedId} onSelect={select} />
      {session && (
        <SessionDetailView
          session={session}
          device={device}
          events={events}
          posted={posted[session.session_id]}
          revoking={revoking === session.session_id}
          revokeFailure={revokeFailure?.id === session.session_id ? revokeFailure.failure : null}
          onRevoke={() => void revoke(session.session_id)}
          onMore={() => void loadMore()}
          moreFailure={moreFailure}
        />
      )}
    </div>
  );
}
