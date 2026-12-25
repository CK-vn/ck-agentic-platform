/** MCP tool approvals for one session: a read, and an operator-gated decision. */
import { useEffect, useState } from 'react';
import { codingPilotApi, type PilotApproval, type PilotSession } from '../../../api/codingPilot';
import { Button } from '../../ui/button';
import { roleGate } from '../rbacGate';
import { FailureNotice, Panel, ReadBody, TD, TH } from './CodingPilotViews';
import { describeFailure, formatTime, reported, type Failure, type Read } from './codingPilotModel';

const TOOL_NOTE: Record<string, string> = {
  draft_pr_preview: 'Synthetic pull request preview.',
  create_draft_pr: 'Creates a draft in the configured GitHub pilot repository.',
};

export function ApprovalsView({ session, read, roleLevel, busy, failure, onDecide }: {
  session: PilotSession;
  read: Read<PilotApproval[]>;
  roleLevel: number | null;
  busy: string | null;
  failure: Failure | null;
  onDecide: (approvalId: string, decision: 'approve' | 'deny') => void;
}) {
  const gate = roleGate(roleLevel, 'OPERATOR', 'Deciding a tool approval');
  const inactive = session.state !== 'active';
  // A policy that does not enable MCP is an answer, not a failed read.
  const disabledByPolicy = read.status === 'error' && read.failure.code === 'mcp_not_enabled_by_policy';

  return (
    <Panel
      title="Tool approvals"
      note="Source: MCP gateway. A different operator account must approve the request."
    >
      {disabledByPolicy ? (
        <p className="text-sm text-slate-500">MCP tools are not enabled by this session&apos;s policy.</p>
      ) : (
        <ReadBody read={read} empty="No tool approvals have been requested.">
          {approvals => (
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead><tr className="border-b border-slate-200">
                  <th className={TH}>Tool</th><th className={TH}>State</th><th className={TH}>Expires</th><th className={TH}>Decision</th>
                </tr></thead>
                <tbody>
                  {approvals.map(a => (
                    <tr key={a.id} className="border-b border-slate-100">
                      <td className={TD}>
                        {reported(a.tool)}
                        {a.tool && TOOL_NOTE[a.tool] && <div className="text-[10px] text-amber-700">{TOOL_NOTE[a.tool]}</div>}
                        {a.review && Object.entries(a.review).map(([name, value]) => (
                          <div key={name} className="whitespace-pre-wrap break-all font-mono text-[10px] text-slate-600">{name}: {value}</div>
                        ))}
                        <div className="text-[10px] text-slate-400 font-mono" title={a.id}>{a.id.slice(0, 12)}</div>
                      </td>
                      <td className={TD}>{reported(a.state)}</td>
                      <td className={TD}>{a.expires_at_epoch ? formatTime(new Date(a.expires_at_epoch * 1000).toISOString()) : 'Not reported'}</td>
                      <td className={TD}>
                        {a.state === 'pending' ? (
                          <div className="flex gap-2">
                            <Button size="sm" disabled={busy !== null || inactive || !gate.allowed} onClick={() => onDecide(a.id, 'approve')}>Approve</Button>
                            <Button size="sm" variant="outline" disabled={busy !== null || inactive || !gate.allowed} onClick={() => onDecide(a.id, 'deny')}>Deny</Button>
                          </div>
                        ) : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!gate.allowed && <div className="text-xs text-slate-500 mt-1">{gate.reason}</div>}
              {inactive && <div className="text-xs text-slate-500 mt-1">Decisions are closed because the session is not active.</div>}
            </div>
          )}
        </ReadBody>
      )}
      {failure && <div className="mt-2"><FailureNotice failure={failure} /></div>}
    </Panel>
  );
}

export function ApprovalsPanel({ session, version, roleLevel, onDecided }: {
  session: PilotSession;
  version: number;
  roleLevel: number | null;
  onDecided: () => void;
}) {
  const [read, setRead] = useState<Read<PilotApproval[]>>({ status: 'loading' });
  const [busy, setBusy] = useState<string | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const sessionId = session.session_id;

  useEffect(() => {
    let cancelled = false;
    codingPilotApi.listApprovals(sessionId).then(
      data => { if (!cancelled) setRead({ status: 'ok', data, readAt: new Date().toISOString() }); },
      error => { if (!cancelled) setRead({ status: 'error', failure: describeFailure(error) }); },
    );
    return () => { cancelled = true; };
  }, [sessionId, version]);

  const decide = async (approvalId: string, decision: 'approve' | 'deny') => {
    setBusy(approvalId);
    setFailure(null);
    try {
      await codingPilotApi.decideApproval(sessionId, approvalId, decision);
    } catch (error) {
      setFailure(describeFailure(error));
    } finally {
      setBusy(null);
      onDecided();
    }
  };

  return (
    <ApprovalsView
      session={session}
      read={read}
      roleLevel={roleLevel}
      busy={busy}
      failure={failure}
      onDecide={(id, decision) => void decide(id, decision)}
    />
  );
}
