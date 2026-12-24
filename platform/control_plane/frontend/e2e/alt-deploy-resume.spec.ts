/**
 * Alternative-route deploys and secrets, API mocked with the shapes the backend really sends.
 *
 * LLM Gateway is the one alternative route with a write-only input: the requester re-types
 * `master_key` after approval and the page posts exactly ONE resubmission to the SAME
 * server-named route with the server's Idempotency-Key. Frontier Agents and Foundry have no
 * secret input, so the backend refuses one with a 400 that names the field.
 */
import { expect, test, type Request } from '@playwright/test';

const RID = 'cmd-0123456789abcdef0123456789abcdef';
const KEY = 'ui-gateway-key-0001';
const SECRET = 'key-typed-in-browser-Ferret';
const ME = { email: 'alice@example.com', role: 'operator', role_level: 1, can_deploy: true };

test('gateway resume: retype -> resubmit once to the recorded route', async ({ page }) => {
  const posts: Request[] = [];
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const { pathname } = new URL(req.url());
    if (pathname === '/api/v1/users/me') return route.fulfill({ json: ME });
    if (pathname === `/api/v1/deployments/intents/${RID}`) {
      return route.fulfill({ json: {
        approval_request_id: RID, status: 'approved', execution_state: 'none', effective_execution_state: 'awaiting_write_only_inputs',
        idempotency_key: KEY, write_only_fields: ['master_key'], route: 'llm_gateway',
        request: { project_name: 'gw', aws_region: 'us-east-1', environment: 'dev', master_key_secret_arn: '', parameters: {} },
        required_role: 'ADMIN', quorum: 1, approvals_count: 1, expires_at: '2030-01-01T00:00:00+00:00', policy_name: '', deployment_id: null,
      } });
    }
    if (pathname === '/api/v1/llm-gateway/deploy' && req.method() === 'POST') {
      posts.push(req);
      return route.fulfill({ json: { deployment_id: 'dep-9', status: 'pending', project_name: 'gw' } });
    }
    if (pathname.startsWith('/api/v1/deployments/dep-9')) {
      return route.fulfill({ json: { deployment_id: 'dep-9', status: 'deploying', status_history: [], outputs: {}, parameters: {} } });
    }
    return route.fulfill({ json: [] });
  });

  await page.goto(`/deployments/create?resume=${RID}`);
  await expect(page.getByTestId('deployment-resume')).toContainText('llm_gateway');
  const submit = page.getByRole('button', { name: 'Resubmit approved request' });
  await expect(submit).toBeDisabled();
  await page.getByLabel('master_key *').fill(SECRET);
  await submit.click();
  await expect(page).toHaveURL(/\/deployments\/dep-9$/);

  expect(posts).toHaveLength(1);
  expect(posts[0].headers()['idempotency-key']).toBe(KEY);
  expect(posts[0].postDataJSON().master_key).toBe(SECRET);
  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  expect(stored).not.toContain(SECRET);
});

test('frontier deploy: a refused secret input is explained and never offered for resume', async ({ page }) => {
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const { pathname } = new URL(req.url());
    if (pathname === '/api/v1/users/me') return route.fulfill({ json: ME });
    if (pathname === '/api/v1/frontier-agents/catalog/aws-devops') {
      return route.fulfill({ json: {
        id: 'aws-devops', name: 'AWS DevOps Agent', description: 'd', status: 'ga', supported_iac_types: ['terraform'],
        coming_soon_iac_types: [], parameters: [{ name: 'agent_space_name', label: 'Agent Space', type: 'string', required: true, default: '', description: '' }],
        advanced_parameters: [],
      } });
    }
    if (pathname === '/api/v1/frontier-agents/deploy' && req.method() === 'POST') {
      return route.fulfill({ status: 400, json: { detail: {
        code: 'unsupported_secret_input',
        message: 'this deployment has no secure input for these secret-looking fields: parameters.agent_space_name',
      } } });
    }
    return route.fulfill({ json: [] });
  });

  await page.goto('/aaas/aws-agents/aws-devops');
  await page.locator('label:has-text("Agent Space") + input').fill('sk-typed-by-mistake-0001');
  await page.getByRole('button', { name: /Deploy via CI\/CD Pipeline/ }).click();
  await expect(page.getByText(/no secure input for these secret-looking fields: parameters\.agent_space_name/)).toBeVisible();
  await expect(page.getByTestId('approval-pending-notice')).toHaveCount(0);
});
