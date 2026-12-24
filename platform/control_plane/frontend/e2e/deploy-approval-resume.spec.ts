/**
 * Secure T04 browser flow, API mocked: a gated deploy shows "waiting for approval" (not
 * a failure), the secret leaves the page, and the requester resumes after approval by
 * re-typing it; the resubmission reuses the server's Idempotency-Key exactly once.
 */
import { expect, test, type Page, type Request } from '@playwright/test';

const RID = 'cmd-0123456789abcdef0123456789abcdef';
const KEY = 'ui-11111111-2222-3333-4444-555555555555';
const SECRET = 'Pw-typed-in-browser-Heron';

async function mockApi(page: Page, posts: Request[]) {
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/v1/users/me') {
      return route.fulfill({ json: { email: 'alice@example.com', role: 'operator', role_level: 1, can_deploy: true } });
    }
    if (url.pathname === `/api/v1/deployments/intents/${RID}`) {
      return route.fulfill({ json: {
        approval_request_id: RID, status: 'approved', execution_state: 'none',
        effective_execution_state: 'awaiting_write_only_inputs', idempotency_key: KEY,
        write_only_fields: ['parameters.langfuse_admin_password'],
        request: { deployment_name: 'langfuse', template_id: 'foundation-stack', iac_type: 'terraform',
          aws_region: 'us-east-1', parameters: { project_name: 'foundation', environment: 'dev' } },
        required_role: 'ADMIN', quorum: 1, approvals_count: 1, expires_at: '2030-01-01T00:00:00+00:00',
        policy_name: 'App deploy', deployment_id: null,
      } });
    }
    if (url.pathname === '/api/v1/deployments' && req.method() === 'POST') {
      posts.push(req);
      return route.fulfill({ json: { deployment_id: 'dep-1', status: 'deploying', deployment_name: 'langfuse',
        template_id: 'foundation-stack', iac_type: 'terraform', aws_region: 'us-east-1', s3_bucket: 'b',
        status_history: [], parameters: {}, outputs: {}, aws_account: null, execution_arn: 'arn:x' }, status: 201 });
    }
    if (url.pathname.startsWith('/api/v1/deployments/dep-1')) {
      return route.fulfill({ json: { deployment_id: 'dep-1', status: 'deploying', status_history: [], outputs: {}, parameters: {} } });
    }
    return route.fulfill({ json: [] });
  });
}

test('resume after approval re-asks the secret, posts once with the server key, stores nothing', async ({ page }) => {
  const posts: Request[] = [];
  await mockApi(page, posts);
  await page.goto(`/deployments/create?resume=${RID}`);

  const card = page.getByTestId('deployment-resume');
  await expect(card).toContainText('Resume approved deployment');
  await expect(card).toContainText('foundation-stack');
  const submit = page.getByRole('button', { name: 'Resubmit approved request' });
  await expect(submit).toBeDisabled(); // the secret must be re-typed first

  await page.getByLabel('langfuse_admin_password *').fill(SECRET);
  await submit.click();
  await expect(page).toHaveURL(/\/deployments\/dep-1$/);

  expect(posts).toHaveLength(1);
  expect(posts[0].headers()['idempotency-key']).toBe(KEY);
  const body = posts[0].postDataJSON();
  expect(body.parameters).toEqual({ project_name: 'foundation', environment: 'dev', langfuse_admin_password: SECRET });

  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  expect(stored).not.toContain(SECRET);
});

test('a requester who is not the owner sees no request details', async ({ page }) => {
  await page.route('**/api/v1/**', (route) => {
    const p = new URL(route.request().url()).pathname;
    if (p.startsWith('/api/v1/deployments/intents/')) {
      return route.fulfill({ status: 404, json: { detail: 'No resumable deployment request with this id' } });
    }
    return route.fulfill({ json: p === '/api/v1/users/me' ? { email: 'bob@example.com', role: 'operator', role_level: 1, can_deploy: true } : [] });
  });
  await page.goto(`/deployments/create?resume=${RID}`);
  await expect(page.getByRole('alert')).toContainText('No resumable deployment request');
  await expect(page.getByRole('button', { name: 'Resubmit approved request' })).toHaveCount(0);
});

test('resubmitting before approval shows a waiting notice (not a failure) and drops the secret', async ({ page }) => {
  const posts: Request[] = [];
  await mockApi(page, posts);
  await page.route('**/api/v1/deployments', (route) => {
    posts.push(route.request());
    return route.fulfill({ status: 202, json: {
      status: 'pending_approval', approval_request_id: RID, action: 'application:deploy', target: 'foundation-stack',
      required_role: 'ADMIN', quorum: 2, expires_at: '2030-01-01T00:00:00+00:00', policy_id: 'p', policy_name: 'App deploy',
      governed: true, write_only_fields: ['parameters.langfuse_admin_password'], idempotency_key: KEY,
      message: 'Approval required before this operation runs. Nothing has been provisioned.',
    } });
  });
  await page.goto(`/deployments/create?resume=${RID}`);
  await page.getByLabel('langfuse_admin_password *').fill(SECRET);
  await page.getByRole('button', { name: 'Resubmit approved request' }).click();

  const notice = page.getByTestId('approval-pending-notice');
  await expect(notice).toContainText('Waiting for approval');
  await expect(notice).toContainText('2 approvals from ADMIN');
  await expect(notice).toContainText('not stored');
  await expect(page.getByRole('alert')).toHaveCount(0); // no error styling
  await expect(page.getByLabel('langfuse_admin_password *')).toHaveCount(0);
  expect(await page.content()).not.toContain(SECRET);
  expect(posts).toHaveLength(1);
});
