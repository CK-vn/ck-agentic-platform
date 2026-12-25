/**
 * Browser flows for publishing a guardrail version and for the vendor consoles, with the API
 * mocked at the network edge (page.route). This is NOT a live AWS or vendor check.
 */
import { expect, test, type Page, type Request, type Route } from '@playwright/test';

const T = '11111111-2222-4333-8444-555555555555';
const BEDROCK = 'abc123def456';
const TEMPLATE = {
  template_id: T, name: 'Bank guard', status: 'active', guardrail_id: BEDROCK, guardrail_arn: null, guardrail_version: 'DRAFT',
  content_filters: [], denied_topics: [], pii_entities: [], sensitive_regexes: [], status_history: [],
  created_at: '2026-12-01T00:00:00', updated_at: '2026-12-01T00:00:00',
};
const SOURCE = { system: 'fake', region: 'us-east-1', fetched_at: '2026-12-23T00:00:00Z', complete: true };

async function mockApi(page: Page, role: [string, number], routes: Record<string, (r: Route, req: Request) => unknown>) {
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    if (path === '/api/v1/users/me') return route.fulfill({ json: { email: 'a@example.com', role: role[0], role_level: role[1], can_deploy: true } });
    const own = routes[path];
    return own ? own(route, req) : route.fulfill({ json: [] });
  });
}

/** `run` is what approving in the queue did: the server publishes then, not when the requester asks again. */
function guardrailApi() {
  const s = { versions: ['DRAFT'], posts: [] as string[], run: 'none' as 'none' | 'succeeded' | 'unknown', checks: [] as Record<string, unknown>[] };
  const routes = {
    '/api/v1/guardrails': (r: Route) => r.fulfill({ json: [TEMPLATE] }),
    [`/api/v1/guardrails/${T}/versions`]: (r: Route) => r.fulfill({ json: { state: 'live', source: SOURCE, data: {
      guardrail_id: BEDROCK, control_plane_events: [], history_note: '', versions: s.versions.map((version) => ({ version, status: 'READY' })) } } }),
    [`/api/v1/guardrails/${T}/publish`]: (r: Route, req: Request) => {
      s.posts.push(req.headers()['idempotency-key']);
      if (s.run === 'unknown') return r.fulfill({ status: 409, json: { detail: { code: 'intent_not_executable', approval_request_id: 'cmd-9',
        status: 'approved', execution_state: 'unknown', message: 'approval request is approved with execution unknown' } } });
      if (s.run === 'none') return r.fulfill({ status: 202, json: { approval_request_id: 'cmd-9', status: 'pending', required_role: 'admin', quorum: 1, expires_at: '2999-01-01T00:00:00Z' } });
      return r.fulfill({ json: { approval_request_id: 'cmd-9', result: { guardrail_id: BEDROCK, guardrail_version: '1', audit: 'recorded' }, evaluation: null, replayed: true } });
    },
  };
  return { s, routes };
}

test('a Bedrock ID in the link is explained and never used as the template ID', async ({ page }) => {
  const { routes } = guardrailApi();
  await mockApi(page, ['operator', 1], routes);
  await page.goto(`/secure/guardrails/tools?tool=history&guardrail=${BEDROCK}`);
  await expect(page.getByTestId('selection-bedrock-id')).toContainText('not a template ID');
  await expect(page.getByTestId('publish-panel')).toHaveCount(0);
  await page.getByRole('button', { name: 'Use this template' }).click();
  await expect(page.getByTestId('guardrail-identity')).toContainText(T);
  await expect(page.getByTestId('guardrail-identity')).toContainText(BEDROCK);
  await expect(page).toHaveURL(new RegExp(`guardrail=${T}`));
});

test('publish: ask, wait, reload after the approval published, then read the result of the same request', async ({ page }) => {
  const { s, routes } = guardrailApi();
  await mockApi(page, ['operator', 1], routes);
  await page.goto(`/secure/guardrails/tools?tool=history&guardrail=${T}`);
  await expect(page.getByTestId('publish-panel')).toContainText('only a DRAFT');
  expect(s.posts).toHaveLength(0);
  await page.getByRole('button', { name: 'Request to publish a version' }).click();
  await expect(page.getByTestId('publish-waiting')).toContainText('has not published anything yet');

  s.run = 'succeeded';
  s.versions = ['DRAFT', '1'];
  await page.reload();
  await expect(page.getByTestId('publish-sent')).toContainText('cmd-9');
  await expect(page.getByTestId('publish-panel')).not.toContainText(/nothing|not published/i); // it is published by now
  await expect(page.getByRole('cell', { name: '1', exact: true })).toBeVisible();
  expect(s.posts).toHaveLength(1); // a reload sends nothing

  await page.getByTestId('publish-submit').click();
  await expect(page.getByTestId('publish-done')).toContainText('Version 1 is published');
  await expect(page.getByRole('cell', { name: '1', exact: true })).toBeVisible();
  expect(s.posts).toHaveLength(2);
  expect(s.posts[1]).toBe(s.posts[0]);
});

test('publish: an unknown outcome keeps its request, and a new one is a separate choice', async ({ page }) => {
  const { s, routes } = guardrailApi();
  await mockApi(page, ['operator', 1], routes);
  await page.goto(`/secure/guardrails/tools?tool=history&guardrail=${T}`);
  await page.getByRole('button', { name: 'Request to publish a version' }).click();
  await expect(page.getByTestId('publish-waiting')).toBeVisible();
  s.run = 'unknown';
  await page.getByRole('button', { name: 'Check the request' }).click();
  await expect(page.getByTestId('publish-unknown')).toContainText('cmd-9');
  await page.reload();
  await expect(page.getByTestId('publish-unknown')).toContainText('cmd-9');
  await page.getByRole('button', { name: 'Check the request again' }).click();
  await expect.poll(() => s.posts.length).toBe(3);
  expect(new Set(s.posts).size).toBe(1);

  s.run = 'none';
  await page.getByRole('button', { name: 'Versions checked, make a new request' }).click();
  await expect(page.getByTestId('publish-waiting')).toBeVisible();
  expect(new Set(s.posts).size).toBe(2);
});

test('a viewer sees why publishing is not available', async ({ page }) => {
  const { routes } = guardrailApi();
  await mockApi(page, ['viewer', 0], routes);
  await page.goto(`/secure/guardrails/tools?tool=history&guardrail=${T}`);
  await expect(page.getByTestId('publish-submit')).toBeDisabled();
});

test('My Guardrails shows both IDs and leads from a DRAFT to publishing', async ({ page }) => {
  const { routes } = guardrailApi();
  await mockApi(page, ['operator', 1], {
    ...routes, '/api/v1/guardrails/store-status': (r) => r.fulfill({ json: { reachable: true, state: 'ok', note: null } }),
  });
  await page.goto('/secure/guardrails');
  const ids = page.getByTestId('guardrail-ids');
  await expect(ids).toContainText(`Template ID:${T}`);
  await expect(ids).toContainText(`Bedrock guardrail ID:${BEDROCK}`);
  await ids.getByRole('link', { name: 'Publish a version' }).click();
  await expect(page.getByTestId('publish-panel')).toBeVisible();
});

const gateway = (id: string, name: string) => ({
  deployment_id: id, deployment_name: name, template_id: 'llm-gateway', status: 'deployed', aws_region: 'us-east-1',
  outputs: { gateway_endpoint: `https://${id}.cloudfront.net` },
});
const consoleOf = (id: string, name: string, state: string, reason: string) => ({
  deployment_id: id, deployment_name: name, region: 'us-east-1', kind: 'litellm', audience: 'litellm-admin',
  url: `https://${id}.cloudfront.net/ui/`, state, reason,
});
const gatewayRoutes = (consoles: unknown[]) => ({
  '/api/v1/secure/integrations': (r: Route) => r.fulfill({ json: { state: 'live', source: SOURCE, data: [] } }),
  '/api/v1/deployments': (r: Route) => r.fulfill({ json: [gateway('gw-one', 'first'), gateway('gw-two', 'second')] }),
  '/api/v1/fsi/vendor-consoles': (r: Route) => r.fulfill({ json: { items: consoles } }),
});

test('two running gateways and an empty registry: both are listed, none is chosen, nothing offers a third', async ({ page, context }) => {
  await mockApi(page, ['admin', 3], gatewayRoutes([
    consoleOf('gw-one', 'first', 'gate_outdated', 'other_key'), consoleOf('gw-two', 'second', 'ready', 'accepted')]));
  await page.goto('/secure/llm-gateway');
  await expect(page.getByTestId('unregistered-gateways')).toContainText('2 gateway deployments are not registered');
  await expect(page.getByTestId('unregistered-gateways')).toContainText('gw-one');
  await expect(page.getByTestId('unregistered-gateways')).toContainText('gw-two');
  await expect(page.getByRole('button', { name: /Deploy/ })).toHaveCount(0);

  const rows = page.getByTestId('vendor-console');
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText('back to the CK home page');
  await expect(rows.nth(0).getByRole('button')).toBeDisabled();
  await expect(rows.nth(1).getByRole('button', { name: 'Open LiteLLM login' })).toBeEnabled();
  // Without a sign-in session no token can be made: the page says so and opens no tab.
  await rows.nth(1).getByRole('button').click();
  await expect(rows.nth(1).getByRole('alert')).toContainText('could not be read');
  expect(context.pages()).toHaveLength(1);
});

test('someone who is not an administrator gets no console list and no request for one', async ({ page }) => {
  let asked = 0;
  await mockApi(page, ['operator', 1], {
    ...gatewayRoutes([]), '/api/v1/fsi/vendor-consoles': (r) => { asked += 1; return r.fulfill({ status: 403, json: {} }); } });
  await page.goto('/secure/llm-gateway');
  await expect(page.getByTestId('unregistered-gateways')).toBeVisible();
  await expect(page.getByTestId('vendor-consoles')).toHaveCount(0);
  expect(asked).toBe(0);
});
