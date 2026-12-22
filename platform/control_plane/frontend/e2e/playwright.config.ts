import path from 'node:path';
import { defineConfig } from '@playwright/test';

// Browser flows against the Vite dev server with the API mocked per test (page.route).
// Run: npx playwright test -c e2e/playwright.config.ts
export default defineConfig({
  testDir: '.',
  timeout: 60_000,
  use: { baseURL: 'http://localhost:3179', headless: true, channel: 'chrome' },
  webServer: {
    command: 'npx vite --port 3179 --strictPort',
    url: 'http://localhost:3179',
    cwd: path.resolve(path.dirname(new URL(import.meta.url).pathname), '..'),
    reuseExistingServer: false,
    timeout: 120_000,
    env: { VITE_COGNITO_USER_POOL_ID: '' },
  },
});
