const http = require('node:http');
const { randomBytes, timingSafeEqual } = require('node:crypto');

const ID = /^[a-f0-9]{32}$/;
const DEVICE_TOKEN = /^ckd_[a-f0-9]{32}\.[A-Za-z0-9_-]{20,128}$/;
const MCP_TOKEN = /^[A-Za-z0-9_-]{43}$/;
const BODY_LIMIT = 32 * 1024;

function trustedUrl(value) {
  const url = typeof value === 'string' && !/[\s\\?#]/u.test(value) ? URL.parse(value) : null;
  if (!url || url.username || url.password || (url.protocol !== 'https:' &&
      !(url.protocol === 'http:' && url.hostname === '127.0.0.1'))) {
    throw new Error('Use the HTTPS address of your CK website.');
  }
  return url;
}

function apiRoot(site) {
  const base = trustedUrl(site).href.replace(/\/+$/, '');
  return (base.endsWith('/api/v1') ? base : base + '/api/v1') + '/govern/coding';
}

async function post(root, path, body, token) {
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
  if (token) headers.Authorization = 'Bearer ' + token;
  let response;
  try {
    response = await fetch(root + path, {
      method: 'POST', headers, body: JSON.stringify(body),
      redirect: 'error', signal: AbortSignal.timeout(15000),
    });
  } catch {
    throw new Error('Could not reach the CK website.');
  }
  if (!response.ok) {
    const payload = await response.json().catch(() => null);
    const code = payload?.detail?.code;
    const reason = typeof code === 'string' && /^[a-z0-9_]{1,70}$/.test(code) ? ' · ' + code : '';
    const error = new Error('CK rejected the request (HTTP ' + response.status + reason + ').');
    error.status = response.status;
    throw error;
  }
  return response.json().catch(() => {
    throw new Error('CK returned an invalid response.');
  });
}

function deviceGrant(reply) {
  if (typeof reply?.device_id !== 'string' || !ID.test(reply.device_id) ||
      typeof reply.device_token !== 'string' || !DEVICE_TOKEN.test(reply.device_token) ||
      !reply.device_token.startsWith('ckd_' + reply.device_id + '.') ||
      !(Date.parse(reply.expires_at) > Date.now())) {
    throw new Error('CK returned invalid device credentials.');
  }
  return { id: reply.device_id, token: reply.device_token, expiresAt: reply.expires_at };
}

function mcpGrant(reply) {
  const id = reply?.session_id;
  if (typeof id !== 'string' || !ID.test(id) || reply.model_route !== 'native' ||
      typeof reply.mcp_gateway?.token !== 'string' || !MCP_TOKEN.test(reply.mcp_gateway.token)) {
    throw new Error('CK did not issue a valid Kiro MCP session.');
  }
  const url = trustedUrl(reply.mcp_gateway.url);
  if (url.pathname !== '/api/v1/govern/coding/sessions/' + id + '/mcp') {
    throw new Error('CK returned an unexpected MCP endpoint.');
  }
  return { id, url: url.href, token: reply.mcp_gateway.token };
}

function jsonError(response, status, code) {
  response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  response.end(JSON.stringify({ detail: { code } }));
}

async function createRelay(grant) {
  const localToken = randomBytes(32).toString('base64url');
  const expected = Buffer.from('Bearer ' + localToken);
  const server = http.createServer(async (request, response) => {
    if (request.url !== '/mcp') return jsonError(response, 404, 'mcp_endpoint_not_found');
    const received = Buffer.from(request.headers.authorization ?? '');
    if (request.headers.origin || request.headers.host !== '127.0.0.1:' + server.address().port ||
        received.length !== expected.length || !timingSafeEqual(received, expected)) {
      return jsonError(response, 403, 'ck_local_mcp_access_denied');
    }
    if (request.method !== 'POST') {
      response.writeHead(405, { Allow: 'POST' }).end();
      return;
    }
    const stop = new AbortController();
    response.once('close', () => stop.abort());
    try {
      const chunks = [];
      let size = 0;
      for await (const chunk of request.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        if (size > BODY_LIMIT) {
          request.resume();
          return jsonError(response, 413, 'mcp_body_too_large');
        }
        chunks.push(chunk);
      }
      const upstream = await fetch(grant.url, {
        method: 'POST', body: Buffer.concat(chunks, size), redirect: 'manual',
        headers: {
          Accept: 'application/json, text/event-stream',
          'Content-Type': 'application/json',
          Authorization: 'Bearer ' + grant.token,
        },
        signal: AbortSignal.any([stop.signal, AbortSignal.timeout(30000)]),
      });
      if (upstream.status === 202) {
        await upstream.body?.cancel();
        response.writeHead(202).end();
        return;
      }
      // Pass JSON-RPC results through. Error bodies from the gateway are not exposed to the IDE.
      if (!upstream.ok) {
        await upstream.body?.cancel();
        if (upstream.status === 401 || upstream.status === 403) {
          return jsonError(response, 403, 'ck_mcp_session_inactive');
        }
        return jsonError(response, 502, 'ck_mcp_gateway_unavailable');
      }
      const body = Buffer.from(await upstream.arrayBuffer());
      response.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      response.end(body);
    } catch {
      if (!response.destroyed) jsonError(response, 502, 'ck_mcp_gateway_unavailable');
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return {
    url: 'http://127.0.0.1:' + server.address().port + '/mcp',
    token: localToken,
    close() {
      server.close();
      server.closeAllConnections();
    },
  };
}

module.exports = { ID, apiRoot, post, deviceGrant, mcpGrant, createRelay };
