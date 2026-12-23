/**
 * Secure F1 + F4 UI: the alternative deploy routes and policy changes answer 202 when an
 * approval is required. The API layer must surface that as "pending", never as a
 * Deployment or an applied policy, and every caller must render it as a wait.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { InternalAxiosRequestConfig } from 'axios';

import client, { appFactoryApi, applicationsApi, frontierAgentsApi } from '../api/client';

const PENDING = {
  status: 'pending_approval', approval_request_id: 'cmd-1', action: 'application:deploy', target: 'x',
  required_role: 'ADMIN', quorum: 1, expires_at: '2030-01-01T00:00:00+00:00', policy_id: '', policy_name: '',
  governed: false, write_only_fields: [], idempotency_key: null, message: 'Approval required',
};
const seen: InternalAxiosRequestConfig[] = [];
const realAdapter = client.defaults.adapter;

beforeEach(() => {
  const mem = new Map<string, string>();
  vi.stubGlobal('localStorage', { getItem: (k: string) => mem.get(k) ?? null, setItem: () => {}, removeItem: () => {} });
  client.defaults.adapter = async (config) => {
    seen.push(config);
    return { status: 202, statusText: '202', data: PENDING, headers: {}, config };
  };
});
afterEach(() => {
  vi.unstubAllGlobals();
  client.defaults.adapter = realAdapter;
  seen.length = 0;
});

const src = (f: string) => readFileSync(join(__dirname, '..', f), 'utf8');

describe('F1: alternative deploy routes are approval outcomes', () => {
  it('every alternative deploy call maps 202 to pending_approval and sends an Idempotency-Key', async () => {
    const outs = [
      await appFactoryApi.deploy('sub-1', 'k-app'),
      await applicationsApi.deployFoundry({ deployment_name: 'd', use_case_name: 'u', framework: 'f', deployment_pattern: 'agentcore', aws_region: 'us-east-1' }, 'k-fdy'),
      await applicationsApi.deployFoundryFromGit({ deployment_name: 'd', codecommit_repo: 'r', codecommit_branch: 'main', use_case_name: 'u', framework: 'f', deployment_pattern: 'agentcore', aws_region: 'us-east-1' }, 'k-git'),
      await frontierAgentsApi.deploy({ deployment_name: 'd', agent_id: 'a', iac_type: 'terraform', aws_region: 'us-east-1' }, 'k-fa'),
    ];
    expect(outs.every((o) => o.kind === 'pending_approval')).toBe(true);
    expect(seen.map((c) => c.headers['Idempotency-Key'])).toEqual(['k-app', 'k-fdy', 'k-git', 'k-fa']);
  });

  it('every caller renders pending instead of navigating to a deployment', () => {
    for (const f of ['components/AppFactory.tsx', 'components/AppDeployCreate.tsx',
      'components/AwsDevOpsAgent.tsx', 'components/AwsSecurityAgent.tsx']) {
      const s = src(f);
      expect(s, f).toContain("outcome.kind === 'pending_approval'");
      expect(s, f).toContain('<ApprovalPendingNotice');
      expect(s, f).not.toMatch(/navigate\(`\/deployments\/\$\{(result|deployment)\.deployment_id\}`\)/);
    }
  });
});

describe('F4: policy changes are requests, not writes', () => {
  it('create/update/remove send an Idempotency-Key and return the pending request', () => {
    const api = src('components/approvals/api.ts');
    for (const m of ["req<PolicyChangePending>('post', P, r, { 'Idempotency-Key': idempotencyKey })",
      "req<PolicyChangePending>('patch', `${P}/${id}`, r, { 'Idempotency-Key': idempotencyKey })",
      "req<PolicyChangePending>('delete', `${P}/${id}`, undefined, { 'Idempotency-Key': idempotencyKey })"]) {
      expect(api).toContain(m);
    }
  });

  it('the policies page shows a not-applied notice and never claims the change happened', () => {
    const page = src('components/approvals/ApprovalPoliciesLanding.tsx');
    expect(page).toContain('data-testid="policy-change-pending"');
    expect(page).toContain('not applied yet');
    expect(page).toContain('you cannot approve your own change');
    expect(page).not.toMatch(/approvalPoliciesApi\.(create|update|remove)\([^)]*\);\s*\n\s*onSaved\(\)/);
  });
});
