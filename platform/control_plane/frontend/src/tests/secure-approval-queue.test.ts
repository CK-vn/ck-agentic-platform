/**
 * Secure T04: the Approval Queue's production "Simulate request" wrote a REAL pending row
 * and let the browser pick the approver role and quorum. The queue now offers a no-write
 * policy preview, and the real-request form sends no policy terms at all.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const read = (p: string) =>
  readFileSync(join(process.cwd(), p), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^\s*\/\/.*$/gm, '');

const QUEUE = read('src/components/approvals/ApprovalQueueLanding.tsx');
const API = read('src/components/approvals/api.ts');

describe('approval queue: no client-supplied approval authority', () => {
  it('has no Simulate request control that writes a row', () => {
    expect(QUEUE).not.toContain('Simulate request');
    expect(QUEUE).not.toContain('SimulateForm');
  });

  it('the preview is the no-write endpoint and takes only kind/id/action', () => {
    expect(QUEUE).toContain('approvalPoliciesApi.preview(');
    expect(API).toMatch(/preview: \(resource_kind: string, resource_id: string, action: string\) =>/);
    expect(API).toContain('`${P}/preview`, { resource_kind, resource_id, action }');
  });

  it('the real-request form never sends role, quorum, SLA or policy id', () => {
    for (const field of ['required_role:', 'quorum:', 'sla_hours:', 'policy_id:', 'policy_name:']) {
      expect(QUEUE).not.toContain(field);
    }
  });

  it('a pending row past its SLA is not offered Approve/Deny', () => {
    expect(QUEUE).toContain('r.effective_status ?? r.status');
    expect(QUEUE).toContain('{canSelect ? (');
  });

  it('structured gate errors render their message, not [object Object]', () => {
    expect(API).toContain("'message' in raw");
  });
});
