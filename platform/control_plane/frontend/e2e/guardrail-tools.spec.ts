/**
 * Secure T08 browser flows with the API mocked at the network edge (page.route). They check
 * what only a browser can: the selection and open tool survive a refresh and the data is
 * re-read from the API, an export downloads the selected id and version, and a gated import
 * shows "waiting for approval" rather than success. This is NOT a live AWS check.
 */
import { expect, test, type Page, type Request } from '@playwright/test';

const TEMPLATE = {
  template_id: 't1', name: 'FSI guard', status: 'active', guardrail_id: 'gr1abc', guardrail_arn: null,
  guardrail_version: 'DRAFT', content_filters: [], denied_topics: [], pii_entities: [], sensitive_regexes: [],
  status_history: [], created_at: '2026-12-01T00:00:00', updated_at: '2026-12-01T00:00:00',
};
const SOURCE = { system: 'aws-bedrock-guardrails', region: 'us-east-1', fetched_at: '2026-12-23T00:00:00Z', complete: true };
const ENVELOPE = {
  schema: 'ck.guardrail.export/v1',
  source: { guardrail_id: 'gr1abc', version: '2', region: 'us-east-1', exported_at: '2026-12-23T00:00:00Z' },
  config: { name: 'fsi-guard', description: 'version two', blockedInputMessaging: 'no', blockedOutputsMessaging: 'no',
    contentPolicyConfig: { filtersConfig: [{ type: 'HATE', inputStrength: 'HIGH', outputStrength: 'HIGH' }] } },
  digest: 'abc123',
};

async function mockApi(page: Page, calls: { versions: number; applies: Request[]; validates: number }, validValidation: boolean) {
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    if (path === '/api/v1/users/me') {
      return route.fulfill({ json: { email: 'alice@example.com', role: 'operator', role_level: 1, can_deploy: true } });
    }
    if (path === '/api/v1/guardrails') return route.fulfill({ json: [TEMPLATE] });
    if (path === '/api/v1/guardrails/t1/versions') {
      calls.versions += 1;
      return route.fulfill({ json: { state: 'live', source: SOURCE, data: {
        guardrail_id: 'gr1abc', control_plane_events: [], history_note: 'AWS records no author.',
        versions: [{ version: 'DRAFT', status: 'READY' }, { version: '2', status: 'READY', description: 'second' }, { version: '1', status: 'READY' }],
      } } });
    }
    if (path === '/api/v1/guardrails/t1/versions/2/export') return route.fulfill({ json: ENVELOPE });
    if (path === '/api/v1/guardrails/import/validate') {
      calls.validates += 1;
      return route.fulfill({ json: validValidation
        ? { valid: true, mode: 'create', errors: [], warnings: [], preserved: [], config_digest: 'abc123', changes: [], target: null }
        : { valid: false, mode: 'create', errors: ['config.name: does not match the required pattern'], warnings: [], preserved: [], config_digest: null, changes: [], target: null } });
    }
    if (path === '/api/v1/guardrails/import/apply') {
      calls.applies.push(req);
      return route.fulfill({ status: 202, json: { approval_request_id: 'cmd-0123', status: 'pending', message: 'Waiting for approval. Nothing has been changed in AWS.' } });
    }
    return route.fulfill({ json: [] });
  });
}

test('selection and open tool survive a refresh, and history is re-read from the API', async ({ page }) => {
  const calls = { versions: 0, applies: [] as Request[], validates: 0 };
  await mockApi(page, calls, true);
  await page.goto('/secure/guardrails/tools');
  await page.getByRole('button', { name: /Version History/ }).click();
  await page.getByLabel('Guardrail', { exact: true }).selectOption('t1');
  await expect(page.getByRole('cell', { name: 'second' })).toBeVisible();
  await expect(page).toHaveURL(/tool=history/);
  await expect(page).toHaveURL(/guardrail=t1/);
  expect(calls.versions).toBe(1);

  await page.reload();
  await expect(page.getByRole('cell', { name: 'second' })).toBeVisible();
  await expect(page.getByLabel('Guardrail', { exact: true })).toHaveValue('t1');
  expect(calls.versions).toBe(2); // re-read from the API, not restored from memory
});

test('export downloads a file named for the selected guardrail and version, with its real content', async ({ page }) => {
  const calls = { versions: 0, applies: [] as Request[], validates: 0 };
  await mockApi(page, calls, true);
  await page.goto('/secure/guardrails/tools?tool=history&guardrail=t1');
  const row = page.getByRole('row').filter({ hasText: 'second' });
  const [download] = await Promise.all([page.waitForEvent('download'), row.getByRole('button', { name: 'Export' }).click()]);
  expect(download.suggestedFilename()).toBe('guardrail-gr1abc-v2.json');
  const body = JSON.parse(await (await import('node:fs/promises')).readFile((await download.path())!, 'utf8'));
  expect(body.config.description).toBe('version two');
  expect(body.digest).toBe('abc123');
});

test('an invalid import cannot be submitted; a valid one is "waiting for approval", not success', async ({ page }) => {
  const bad = { versions: 0, applies: [] as Request[], validates: 0 };
  await mockApi(page, bad, false);
  await page.goto('/secure/guardrails/tools?tool=import-export');
  await page.getByLabel('Export file contents').fill(JSON.stringify(ENVELOPE));
  await page.getByRole('button', { name: /Validate/ }).click();
  await expect(page.getByTestId('import-report')).toContainText('Not valid. Nothing was written.');
  await expect(page.getByRole('button', { name: 'Submit for approval' })).toBeDisabled();
  expect(bad.applies).toHaveLength(0);

  await page.unroute('**/api/v1/**');
  const good = { versions: 0, applies: [] as Request[], validates: 0 };
  await mockApi(page, good, true);
  await page.getByRole('button', { name: /Validate/ }).click();
  await expect(page.getByTestId('import-report')).toContainText('Valid. Nothing has been written.');
  await page.getByRole('button', { name: 'Submit for approval' }).click();
  await expect(page.getByTestId('import-pending')).toContainText('Waiting for approval');
  await expect(page.getByTestId('import-pending')).toContainText('Nothing has been changed in AWS');
  await expect(page.getByTestId('import-done')).toHaveCount(0);
  expect(good.applies).toHaveLength(1);
  expect(good.applies[0].headers()['idempotency-key']).toMatch(/^ui-/);
});

test('an unsaved-draft test asks for approval first, creates nothing, and runs only when resent with the same key', async ({ page }) => {
  const posts: Request[] = [];
  let approved = false;
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    if (path === '/api/v1/users/me') return route.fulfill({ json: { email: 'alice@example.com', role: 'operator', role_level: 1, can_deploy: true } });
    if (path.endsWith('/validation-runs')) return route.fulfill({ json: { state: 'live', source: SOURCE, data: [] } });
    if (path === '/api/v1/guardrails/tools/evaluate-cases') {
      posts.push(req);
      if (!approved) return route.fulfill({ status: 202, json: { approval_request_id: 'cmd-77', status: 'pending', message: 'Waiting for approval. Nothing has been changed in AWS.' } });
      return route.fulfill({ json: {
        approval_request_id: 'cmd-77', result: { audit: 'recorded' },
        evaluation: { kind: 'grounding', target: { temporary: true, version: 'DRAFT', draft_id: 'abc', cleanup: 'done' },
          results: [{ id: 'c1', action: 'blocked', detail: { grounding: [{ type: 'GROUNDING', score: 0.2, threshold: 0.7, action: 'BLOCKED' }] } }],
          summary: { blocked: 1, allowed: 0, error: 0, total: 1 }, metrics: null, metrics_reason: 'no_labels', evaluated_at: '2026-12-23T00:00:00Z', note: '' } } });
    }
    return route.fulfill({ json: [] });
  });
  await page.goto('/secure/guardrails/tools?tool=grounding');
  await page.getByLabel('Case 1 source', { exact: true }).fill('The fee is 2%.');
  await page.getByLabel('Case 1 question', { exact: true }).fill('What is the fee?');
  await page.getByLabel('Case 1 response', { exact: true }).fill('The fee is 9%.');
  await page.getByRole('button', { name: /Request a test of 1 case/ }).click();
  await expect(page.getByTestId('draft-test-pending')).toContainText('Nothing has been created in AWS');
  await expect(page.getByTestId('run-result')).toHaveCount(0);

  approved = true;
  await page.getByRole('button', { name: /Send the same cases again/ }).click();
  await expect(page.getByTestId('run-result')).toContainText('Intervened');
  await expect(page.getByTestId('metrics-withheld')).toContainText('No precision or recall');
  expect(posts).toHaveLength(2);
  expect(posts[1].headers()['idempotency-key']).toBe(posts[0].headers()['idempotency-key']);
  expect(posts[1].postData()).toBe(posts[0].postData());
});
