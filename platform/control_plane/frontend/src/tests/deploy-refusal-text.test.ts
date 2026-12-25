/** A deploy refusal reaches the page through the axios interceptor. This runs the real one. */
import { AxiosError, type AxiosAdapter } from 'axios';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import client, { applicationsApi, deployErrorMessage } from '../api/client';

beforeAll(() => { vi.stubGlobal('localStorage', { getItem: () => null }); });
afterAll(() => { vi.unstubAllGlobals(); });

const refuse = (code: string): AxiosAdapter => async (config) => {
  throw new AxiosError('Request failed', 'ERR_BAD_RESPONSE', config, null, {
    status: 503, statusText: '', headers: {}, config, data: { detail: { code, message: `server text for ${code}`, retryable: true } } });
};

async function shown(code: string) {
  const before = client.defaults.adapter;
  client.defaults.adapter = refuse(code);
  try {
    await applicationsApi.deployFoundry({ deployment_name: 'd', use_case_name: 'u', framework: 'f' } as never, 'key-1');
    throw new Error('was not refused');
  } catch (e) {
    return { text: deployErrorMessage(e), code: (e as { detail?: { code?: string } }).detail?.code };
  } finally { client.defaults.adapter = before; }
}

describe('a refused Foundry deploy', () => {
  it('says who must set up the Langfuse project, then the server\'s details, and keeps the code', async () => {
    expect(await shown('langfuse_project_not_ready')).toEqual({ code: 'langfuse_project_not_ready',
      text: 'Langfuse has no project for this use case. A Langfuse admin must create the project, and an operator must store its keys, before this can be deployed. '
        + 'server text for langfuse_project_not_ready' });
  });

  it.each(['llm_gateway_not_ready', 'toString'])('shows the server\'s own message for %s', async (code) => {
    expect((await shown(code)).text).toBe(`server text for ${code}`);
  });
});
