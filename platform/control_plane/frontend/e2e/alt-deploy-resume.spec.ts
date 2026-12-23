/**
 * Secure F1 review: an alternative-route (Frontier Agents) deploy with a write-only input.
 * 202 -> "waiting for approval" notice with a resume link -> (approval happens elsewhere)
 * -> the requester re-types the secret -> exactly ONE resubmission to the SAME server-named
 * route with the server's Idempotency-Key. API mocked; no secret reaches browser storage.
 */
import { expect, test, type Request } from '@playwright/test';

const RID = 'cmd-0123456789abcdef0123456789abcdef';
const KEY = 'ui-frontier-key-0001';
const SECRET = 'tok-typed-in-browser-Ferret';

test('frontier deploy: 202 -> resume -> retype -> resubmit once to the recorded route', async ({ page }) => {
  const deployPosts: Request[] = [];
  let approved = false;
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/v1/users/me') {
      return route.fulfill({ json: { email: 'alice@example.com', role: 'operator', role_level: 1, can_deploy: true } });
    }
    if (url.pathname === '/api/v1/frontier-agents/catalog/aws-devops') {
      return route.fulfill({ json: {
        id: 'aws-devops', name: 'AWS DevOps Agent', description: 'd', status: 'ga', supported_iac_types: ['terraform'],
        coming_soon_iac_types: [], parameters: [{ name: 'api_token', label: 'API token', type: 'string', required: true, default: '', description: '' }],
        advanced_parameters: [],
      } });
    }
    if (url.pathname === '/api/v1/frontier-agents/deploy' && req.method() === 'POST') {
      deployPosts.push(req);
      if (!approved) {
        return route.fulfill({ status: 202, json: {
          status: 'pending_approval', approval_request_id: RID, action: 'application:deploy', target: 'frontier-agents-aws-devops',
          required_role: 'ADMIN', quorum: 1, expires_at: '2030-01-01T00:00:00+00:00', policy_id: '', policy_name: '',
          governed: false, write_only_fields: ['parameters.api_token'], idempotency_key: KEY,
          message: 'Approval required before this operation runs. Nothing has been provisioned.',
        } });
      }
      return route.fulfill({ status: 201, json: { deployment_id: 'dep-9', status: 'deploying', status_history: [], outputs: {}, parameters: {} } });
    }
    if (url.pathname === `/api/v1/deployments/intents/${RID}`) {
      return route.fulfill({ json: {
        approval_request_id: RID, status: 'approved', execution_state: 'none', effective_execution_state: 'awaiting_write_only_inputs',
        idempotency_key: KEY, write_only_fields: ['parameters.api_token'], route: 'frontier',
        request: { deployment_name: 'aws-devops-agent', agent_id: 'aws-devops', iac_type: 'terraform', aws_region: 'us-east-1', parameters: {} },
        required_role: 'ADMIN', quorum: 1, approvals_count: 1, expires_at: '2030-01-01T00:00:00+00:00', policy_name: '', deployment_id: null,
      } });
    }
    if (url.pathname.startsWith('/api/v1/deployments/dep-9')) {
      return route.fulfill({ json: { deployment_id: 'dep-9', status: 'deploying', status_history: [], outputs: {}, parameters: {} } });
    }
    return route.fulfill({ json: [] });
  });

  await page.goto('/aaas/aws-agents/aws-devops');
  await page.locator('label:has-text("API token") + input').fill(SECRET);
  await page.getByRole('button', { name: /Deploy via CI\/CD Pipeline/ }).click();
  const notice = page.getByTestId('approval-pending-notice');
  await expect(notice).toContainText('Waiting for approval');
  await expect(notice).toContainText('not stored');
  expect(deployPosts).toHaveLength(1);
  const firstKey = deployPosts[0].headers()['idempotency-key'];
  expect(firstKey).toBeTruthy();

  approved = true; // another ADMIN approves in the queue
  await notice.getByRole('link', { name: 'Resume after approval' }).click();
  await expect(page.getByTestId('deployment-resume')).toContainText('aws-devops');
  await page.getByLabel('api_token *').fill(SECRET);
  await page.getByRole('button', { name: 'Resubmit approved request' }).click();
  await expect(page).toHaveURL(/\/deployments\/dep-9$/);

  expect(deployPosts).toHaveLength(2); // the original 202 + exactly one resubmission
  const resub = deployPosts[1];
  expect(new URL(resub.url()).pathname).toBe('/api/v1/frontier-agents/deploy');
  expect(resub.headers()['idempotency-key']).toBe(KEY);
  expect(resub.postDataJSON().parameters).toEqual({ api_token: SECRET });
  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  expect(stored).not.toContain(SECRET);
});
