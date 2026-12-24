/**
 * Secure T04 deploy UI: a 202 is "waiting for approval", never a deployment, and secret
 * inputs never outlive the request that carried them.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { InternalAxiosRequestConfig } from 'axios';

import client, {
  deploymentsApi,
  RESUBMIT_PATHS,
  deployErrorMessage,
  newIdempotencyKey,
  submissionKey,
  type DeployApprovalPending,
  type DeployResumeInfo,
} from '../api/client';
import { resumePayload, withoutWriteOnly } from '../components/DeploymentCreate';
import type { DeploymentCreate } from '../types';

const PENDING: DeployApprovalPending = {
  status: 'pending_approval',
  approval_request_id: 'cmd-0123456789abcdef0123456789abcdef',
  action: 'application:deploy',
  target: 'llm-gateway',
  required_role: 'ADMIN',
  quorum: 2,
  expires_at: '2030-01-01T00:00:00+00:00',
  policy_id: 'p-1',
  policy_name: 'App deploy',
  governed: true,
  write_only_fields: ['parameters.master_key'],
  idempotency_key: 'ui-key-1',
  message: 'Approval required',
};

const seen: InternalAxiosRequestConfig[] = [];
const realAdapter = client.defaults.adapter;

function respond(status: number, data: unknown) {
  client.defaults.adapter = async (config) => {
    seen.push(config);
    return { status, statusText: String(status), data, headers: {}, config };
  };
}

beforeEach(() => {
  const mem = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (k: string) => mem.get(k) ?? null,
    setItem: (k: string, v: string) => void mem.set(k, v),
    removeItem: (k: string) => void mem.delete(k),
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  client.defaults.adapter = realAdapter;
  seen.length = 0;
});

const REQ: DeploymentCreate = {
  deployment_name: 'gw', template_id: 'llm-gateway', iac_type: 'terraform', aws_region: 'us-east-1',
  parameters: { rpm: 10, master_key: 'sk-raw-typed-secret' },
};

describe('client: 202 is an approval outcome, not a Deployment', () => {
  it('submit maps 202 to pending_approval and sends the Idempotency-Key', async () => {
    respond(202, PENDING);
    const out = await deploymentsApi.submit(REQ, 'ui-key-1');
    expect(out).toEqual({ kind: 'pending_approval', pending: PENDING });
    expect(seen[0].headers['Idempotency-Key']).toBe('ui-key-1');
  });

  it('submit maps 201 to done', async () => {
    respond(201, { deployment_id: 'd-1' });
    const out = await deploymentsApi.submit(REQ, 'ui-key-2');
    expect(out.kind).toBe('done');
  });

  it('destroy/redeploy carry the key too', async () => {
    respond(202, { ...PENDING, write_only_fields: [], idempotency_key: null });
    await deploymentsApi.submitDestroy('d-1', 'ui-key-d');
    await deploymentsApi.submitRedeploy('d-1', 'ui-key-r');
    expect(seen.map((c) => c.headers['Idempotency-Key'])).toEqual(['ui-key-d', 'ui-key-r']);
  });

  it('the untyped create/destroy/redeploy calls are gone: every caller handles DeployOutcome', () => {
    const api = deploymentsApi as Record<string, unknown>;
    for (const legacy of ['create', 'destroyDeployment', 'redeployDeployment']) expect(api[legacy]).toBeUndefined();
  });

  it('resume GET is the read-only intents endpoint', async () => {
    respond(200, {});
    await deploymentsApi.getResume('cmd-1');
    expect(seen[0].method).toBe('get');
    expect(seen[0].url).toBe('/api/v1/deployments/intents/cmd-1');
  });

  it('a structured gate error reaches callers as its message, with code attached', async () => {
    client.defaults.adapter = async (config) => {
      const err = Object.assign(new Error('Request failed with status code 409'), {
        isAxiosError: true, config,
        response: { status: 409, statusText: '409', headers: {}, config,
          data: { detail: { code: 'legacy_raw_secret_migration_required', message: 'migrate it before redeploying' } } },
      });
      throw err;
    };
    const e = await deploymentsApi.submitRedeploy('d-1', 'ui-key-x').catch((x) => x);
    expect(e.message).toBe('migrate it before redeploying');
    expect(e.detail.code).toBe('legacy_raw_secret_migration_required');
    expect(deployErrorMessage(e)).toBe('migrate it before redeploying');
  });

  it('structured gate errors render their message', () => {
    const e = { response: { data: { detail: { code: 'idempotency_conflict', message: 'used for a different command' } } } };
    expect(deployErrorMessage(e)).toBe('used for a different command');
  });

  it('keys are unique and pass the server grammar', () => {
    const a = newIdempotencyKey();
    expect(a).not.toBe(newIdempotencyKey());
    expect(a).toMatch(/^[A-Za-z0-9._:-]{8,128}$/);
  });
});

describe('secret inputs do not outlive the 202', () => {
  it('withoutWriteOnly removes the secret value and keeps the rest', () => {
    const cleared = withoutWriteOnly(REQ, PENDING.write_only_fields);
    expect(cleared.parameters).toEqual({ rpm: 10 });
    expect(JSON.stringify(cleared)).not.toContain('sk-raw-typed-secret');
  });

  it('resumePayload = the stored request plus only the re-typed write-only fields', () => {
    const info = {
      idempotency_key: 'ui-key-1',
      write_only_fields: ['parameters.master_key'],
      request: { ...REQ, parameters: { rpm: 10 } },
    } as unknown as DeployResumeInfo;
    expect(resumePayload(info, { 'parameters.master_key': 'retyped' }).parameters).toEqual({ rpm: 10, master_key: 'retyped' });
  });

  it('no deploy surface writes to browser storage or polls with form state', () => {
    for (const f of [
      'components/DeploymentCreate.tsx', 'components/DeploymentDetail.tsx', 'components/RefImplDeployCreate.tsx',
      'components/LLMGateway.tsx', 'components/llm-gateway/GatewayOverview.tsx', 'components/Observability.tsx',
      'components/deployments/ApprovalPendingNotice.tsx',
    ]) {
      const src = readFileSync(join(__dirname, '..', f), 'utf8');
      expect(src, f).not.toMatch(/(local|session)Storage\.setItem/);
      expect(src, f).not.toMatch(/setInterval\([^)]*submit/);
    }
  });

  it('every gated deploy call site handles pending instead of navigating', () => {
    for (const f of [
      'components/DeploymentCreate.tsx', 'components/RefImplDeployCreate.tsx', 'components/LLMGateway.tsx',
      'components/llm-gateway/GatewayOverview.tsx', 'components/Observability.tsx', 'components/DeploymentDetail.tsx',
    ]) {
      const src = readFileSync(join(__dirname, '..', f), 'utf8');
      expect(src, f).toContain("kind === 'pending_approval'");
      expect(src, f).not.toMatch(/deploymentsApi\.(create|destroyDeployment|redeployDeployment)\(/);
    }
  });

  it('pending is styled as a notice, not a failure', () => {
    const src = readFileSync(join(__dirname, '..', 'components/deployments/ApprovalPendingNotice.tsx'), 'utf8');
    expect(src).toContain('role="status"');
    expect(src).not.toMatch(/bg-red|text-red/);
  });
});


describe('an Idempotency-Key per command, not per page', () => {
  const A = { ...REQ, deployment_name: 'gw-a' };
  const B = { ...REQ, deployment_name: 'gw-b' };

  it('a retry of the same command reuses the key (lost response / 5xx must replay)', () => {
    const first = submissionKey(null, A);
    expect(submissionKey(first, structuredClone(A)).key).toBe(first.key);
  });

  it('a changed command gets a new key (no replay, no 409 on the old request)', () => {
    const first = submissionKey(null, A);
    expect(submissionKey(first, B).key).not.toBe(first.key);
  });

  it('second deployment: after the first completes, Deploy Another resets -> same fields get a NEW key', () => {
    const first = submissionKey(null, A); // first deployment submitted and completed
    const afterReset = null;              // "Deploy Another" drops the submission
    const second = submissionKey(afterReset, A);
    expect(second.key).not.toBe(first.key);
  });

  it('Deploy Another, a 202 and every create caller manage the key explicitly', () => {
    const wizard = readFileSync(join(__dirname, '..', 'components/DeploymentCreate.tsx'), 'utf8');
    const reset = wizard.slice(wizard.indexOf('setSuccessResult(null); setStep(0);'), wizard.indexOf('>Deploy Another<'));
    expect(reset).toContain('setSubmission(null)');
    expect(wizard).toContain('submissionKey(submission, body)');
    for (const f of ['components/RefImplDeployCreate.tsx', 'components/LLMGateway.tsx',
      'components/llm-gateway/GatewayOverview.tsx', 'components/Observability.tsx']) {
      const src = readFileSync(join(__dirname, '..', f), 'utf8');
      expect(src, f).toContain('submissionKey(lastSubmission.current, body)');
      expect(src, f).toContain('lastSubmission.current = null;'); // dropped on 202
      expect(src, f).not.toContain('newIdempotencyKey()');
    }
  });
});

describe('resume resubmits only to a fixed route table', () => {
  it('known routes post to their fixed URL with the server key', async () => {
    for (const [route, url] of Object.entries(RESUBMIT_PATHS)) {
      respond(201, { deployment_id: 'd-1' });
      await deploymentsApi.resubmit(route, { x: 1 }, 'srv-key');
      expect(seen.at(-1)?.url).toBe(url);
      expect(seen.at(-1)?.headers['Idempotency-Key']).toBe('srv-key');
    }
    expect(Object.isFrozen(RESUBMIT_PATHS)).toBe(true);
  });

  it('an unknown or URL-shaped route is refused before any request', async () => {
    respond(201, {});
    for (const route of ['app_factory', 'evil', '/api/v1/anything', 'constructor', '__proto__']) {
      await expect(deploymentsApi.resubmit(route, {}, 'k')).rejects.toThrow();
    }
    expect(seen).toHaveLength(0);
  });
});
