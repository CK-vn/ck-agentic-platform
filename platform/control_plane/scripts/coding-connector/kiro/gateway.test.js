const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { apiRoot, deviceGrant, mcpGrant, createRelay } = require('./gateway');

const id = 'b'.repeat(32);
const remoteToken = 'a'.repeat(43);
const route = '/api/v1/govern/coding/sessions/' + id + '/mcp';

test('only the issued CK protocol route and valid credentials are accepted', () => {
  const reply = { session_id: id, model_route: 'native', mcp_gateway: {
    url: 'https://ck.example' + route, token: remoteToken,
  } };
  assert.equal(apiRoot('https://ck.example/'), 'https://ck.example/api/v1/govern/coding');
  assert.throws(() => apiRoot('https://ck.example@elsewhere.example'));
  assert.throws(() => apiRoot('http://ck.example'));
  assert.equal(mcpGrant(reply).url, 'https://ck.example' + route);
  assert.throws(() => mcpGrant({ ...reply, session_id: 'a'.repeat(32) }));
  assert.throws(() => mcpGrant({ ...reply, model_route: 'gateway' }));
  assert.throws(() => deviceGrant({
    device_id: id, device_token: 'ckd_' + 'c'.repeat(32) + '.' + remoteToken, expires_at: '2099-01-01',
  }));
});

test('authenticated Kiro requests are relayed to CK and access ends on server revocation', async t => {
  const requests = [];
  let revoked = false;
  let redirect = false;
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    requests.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(Buffer.concat(chunks)) });
    if (revoked) {
      res.writeHead(403).end('private diagnostic');
    } else if (redirect) {
      res.writeHead(307, { Location: '/redirected' }).end();
    } else {
      res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"jsonrpc":"2.0","id":1,"result":{}}');
    }
  });
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  t.after(() => { upstream.close(); upstream.closeAllConnections(); });
  const relay = await createRelay({ url: 'http://127.0.0.1:' + upstream.address().port + route, token: remoteToken });
  t.after(() => relay.close());
  const action = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
  const send = (token, init = {}) => fetch(relay.url, {
    method: 'POST', body: JSON.stringify(action),
    headers: { Authorization: 'Bearer ' + token, ...init },
  });

  assert.equal((await send('wrong token')).status, 403);
  assert.equal((await send(relay.token, { Origin: 'https://example.com' })).status, 403);
  assert.equal(requests.length, 0);
  assert.equal((await send(relay.token)).status, 200);
  assert.deepEqual(requests[0], { url: route, auth: 'Bearer ' + remoteToken, body: action });

  redirect = true;
  assert.equal((await send(relay.token)).status, 502);
  assert.equal(requests.length, 2);
  revoked = true;
  const response = await send(relay.token);
  assert.equal(response.status, 403);
  assert.deepEqual(await response.json(), { detail: { code: 'ck_mcp_session_inactive' } });
});
