import { useEffect, useState, type FormEvent } from 'react';
import client from '../../../api/client';
import type { HarnessId } from '../../../api/codingPilot';
import { Button } from '../../ui/button';
import { describeFailure } from './codingPilotModel';

const paths = '/api/v1/govern/coding/policies';
const harnesses: { id: HarnessId; label: string }[] = [
  { id: 'claude-code', label: 'Claude Code' },
  { id: 'codex-cli', label: 'Codex CLI' },
  { id: 'kiro-cli', label: 'Kiro CLI' },
];
const fields = 'w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

interface Policy {
  policy_id: string;
  display_name: string;
  version: number;
  harnesses: HarnessId[];
  models: string[];
  allowed_tools: string[];
  blocked_tools: string[];
  allowed_tier: 'read_only' | 'read_write' | 'full';
  mcp_enabled: boolean;
}

const initial = (): Policy => ({
  policy_id: '', display_name: '', version: 0, harnesses: [],
  models: [], allowed_tools: [], blocked_tools: [], allowed_tier: 'read_only', mcp_enabled: false,
});

const parts = (value: string) => value.split(',').map(x => x.trim()).filter(Boolean);

export default function CodingPilotPolicies({ canPublish }: { canPublish: boolean }) {
  const [opened, setOpened] = useState(false);
  const [policies, setPolicies] = useState<Policy[] | null>(null);
  const [selected, setSelected] = useState<Policy | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [publishing, setPublishing] = useState(false);

  useEffect(() => {
    if (!opened) return;
    let active = true;
    void client.get(paths).then(({ data }) => {
      if (!Array.isArray(data?.items)) throw new Error('The server answered without a policy list.');
      if (active) {
        setPolicies(data.items);
        setError('');
      }
    }).catch(cause => {
      if (active) setError(describeFailure(cause).message);
    });
    return () => { active = false; };
  }, [opened]);

  const publish = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!selected || !canPublish || !selected.harnesses.length) return;
    const form = new FormData(event.currentTarget);
    const policy = {
      display_name: String(form.get('display_name')).trim(),
      harnesses: selected.harnesses,
      models: parts(String(form.get('models'))),
      allowed_tools: parts(String(form.get('allowed_tools'))),
      blocked_tools: parts(String(form.get('blocked_tools'))),
      allowed_tier: selected.allowed_tier,
      mcp_enabled: form.get('mcp_enabled') === 'on',
    };
    const id = String(form.get('policy_id')).trim();
    setPublishing(true);
    setError('');
    setNotice('');
    try {
      const { data } = await client.post(`${paths}/${encodeURIComponent(id)}/publish`, {
        ...policy, expected_version: selected.version,
      });
      if (typeof data?.version !== 'number') throw new Error('The server answered without a policy version.');
      const updated = { ...policy, policy_id: id, version: data.version as number };
      setPolicies(current => [...(current ?? []).filter(item => item.policy_id !== id), updated]);
      setSelected(updated);
      setNotice(`${policy.display_name} revision ${updated.version} published.`);
    } catch (cause) {
      setError(describeFailure(cause).message);
    } finally {
      setPublishing(false);
    }
  };

  return (
    <details className="rounded-lg border bg-card p-4" onToggle={event => setOpened(event.currentTarget.open)}>
      <summary className="cursor-pointer font-semibold">Pilot policies</summary>
      <div className="mt-3 space-y-3">
        <p className="text-sm text-muted-foreground">Published revisions control model access and MCP tools for newly launched pilot sessions.</p>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        {notice && <p role="status" className="text-sm">{notice}</p>}
        {policies === null && !error && <p className="text-sm text-muted-foreground">Loading policies…</p>}
        {policies?.length === 0 && <p className="text-sm text-muted-foreground">No policies published for this pilot.</p>}
        {policies?.map(policy => (
          <div key={policy.policy_id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3">
            <div>
              <p className="text-sm font-medium">{policy.display_name} · revision {policy.version}</p>
              <p className="text-xs text-muted-foreground">{policy.harnesses.join(', ')} · MCP {policy.mcp_enabled ? 'enabled' : 'disabled'}</p>
            </div>
            {canPublish && <Button type="button" variant="outline" size="sm" onClick={() => setSelected(policy)}>Edit revision</Button>}
          </div>
        ))}
        {canPublish && <Button type="button" variant="outline" size="sm" onClick={() => setSelected(initial())}>New policy</Button>}
        {canPublish && selected && (
          <form key={`${selected.policy_id}:${selected.version}`} onSubmit={publish} className="grid gap-3 rounded-md border p-3">
            <div className="grid gap-3 md:grid-cols-2">
              <label className="text-sm">Policy ID
                <input className={fields} name="policy_id" defaultValue={selected.policy_id} readOnly={selected.version > 0}
                  required pattern={String.raw`[a-z0-9][a-z0-9\-]{0,63}`} maxLength={64} />
              </label>
              <label className="text-sm">Display name
                <input className={fields} name="display_name" defaultValue={selected.display_name} required maxLength={128} />
              </label>
            </div>
            <fieldset className="flex flex-wrap gap-3 text-sm">
              <legend className="mb-2">Assign to</legend>
              {harnesses.map(harness => (
                <label key={harness.id} className="flex items-center gap-2">
                  <input type="checkbox" checked={selected.harnesses.includes(harness.id)} onChange={event => {
                    const next = event.currentTarget.checked;
                    setSelected(current => current ? {
                      ...current, harnesses: next
                        ? [...current.harnesses, harness.id] : current.harnesses.filter(id => id !== harness.id),
                    } : null);
                  }} />
                  {harness.label}
                </label>
              ))}
            </fieldset>
            <label className="text-sm">Model aliases, comma-separated
              <input className={fields} name="models" defaultValue={selected.models.join(', ')} />
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" name="mcp_enabled" defaultChecked={selected.mcp_enabled} /> Enable pilot MCP tools
            </label>
            <div className="grid gap-3 md:grid-cols-2">
              <label className="text-sm">Allowed MCP tools
                <input className={fields} name="allowed_tools" defaultValue={selected.allowed_tools.join(', ')}
                  placeholder="onboarding_standard, draft_pr_preview" />
              </label>
              <label className="text-sm">Blocked MCP tools
                <input className={fields} name="blocked_tools" defaultValue={selected.blocked_tools.join(', ')} />
              </label>
            </div>
            <div className="flex gap-2">
              <Button type="submit" disabled={publishing || !selected.harnesses.length}>Publish revision</Button>
              <Button type="button" variant="ghost" onClick={() => setSelected(null)}>Cancel</Button>
            </div>
          </form>
        )}
      </div>
    </details>
  );
}
