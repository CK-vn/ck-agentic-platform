const vscode = require('vscode');
const fs = require('node:fs/promises');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { ID, apiRoot, post, deviceGrant, mcpGrant, createRelay } = require('./gateway');

const DEVICE = 'ck.kiro.device';
const CONFIG_HASH = 'ck.kiro.mcpConfigHash';
const HARNESS = 'kiro-ide';
const DEMO_FOLDER = 'ck-kiro-onboarding-demo';
let live;
let busy = false;

function demoFolder(context) {
  return path.join(context.globalStorageUri.fsPath, DEMO_FOLDER);
}

async function openWorkspace(context) {
  const folder = demoFolder(context);
  await fs.mkdir(folder, { recursive: true, mode: 0o700 });
  try {
    await fs.writeFile(path.join(folder, 'onboarding.py'), [
      '"""Synthetic CK onboarding example. Use the CK MCP tool to read the validation standard."""',
      '',
      'def create_onboarding(payload):',
      '    return 201, {"name": payload.get("name"), "email": payload.get("email")}',
      '',
    ].join('\n'), { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  await vscode.commands.executeCommand('vscode.openFolder', vscode.Uri.file(folder), { forceNewWindow: true });
}

async function inDemoWorkspace(context) {
  const folders = vscode.workspace.workspaceFolders;
  if (folders?.length !== 1 || folders[0].uri.scheme !== 'file' || vscode.env.remoteName) return false;
  const expected = await fs.realpath(demoFolder(context)).catch(() => null);
  return expected !== null && expected === await fs.realpath(folders[0].uri.fsPath);
}

function hash(content) {
  return createHash('sha256').update(content).digest('hex');
}

async function clearManagedConfig(context, file) {
  const content = await fs.readFile(file).catch(error => {
    if (error.code !== 'ENOENT') throw error;
  });
  if (content) {
    if (hash(content) !== context.workspaceState.get(CONFIG_HASH)) return false;
    await fs.unlink(file);
  }
  await context.workspaceState.update(CONFIG_HASH, undefined);
  return true;
}

async function writeManagedConfig(context, file, relay) {
  const config = JSON.stringify({
    mcpServers: {
      ck_gateway: { url: relay.url, headers: { Authorization: 'Bearer ' + relay.token }, autoApprove: [] },
    },
  }, null, 2) + '\n';
  await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  await context.workspaceState.update(CONFIG_HASH, hash(config));
  try {
    await fs.writeFile(file, config, { flag: 'wx', mode: 0o600 });
  } catch (error) {
    await context.workspaceState.update(CONFIG_HASH, undefined);
    throw error;
  }
}

async function askForEnrollment(context, root) {
  const site = new URL(root).origin;
  const code = await vscode.window.showInputBox({
    title: 'Enroll Kiro with ' + site,
    prompt: 'Paste the one-time enrollment code from Devices & Sessions on CK.',
    password: true,
    validateInput: value => /^[A-Za-z0-9_-]{16,128}$/.test(value.trim()) ? undefined : 'Enter a CK enrollment code.',
  });
  if (!code) return;
  await context.secrets.store(DEVICE + '.check', 'ready');
  await context.secrets.delete(DEVICE + '.check');
  const grant = deviceGrant(await post(root, '/enrollments/exchange', { code: code.trim() }));
  await context.secrets.store(DEVICE, JSON.stringify({ ...grant, root }));
  return grant;
}

async function release(root, device, id) {
  const result = await post(root, '/sessions/' + id + '/close', {}, device.token).catch(() => null);
  if (result?.state !== 'revoked') {
    void vscode.window.showWarningMessage('CK has not confirmed session closure. Check session ' + id + ' on the CK website.');
  }
}

async function connect(context) {
  if (!(await inDemoWorkspace(context))) {
    const choice = await vscode.window.showInformationMessage(
      'Use the CK synthetic onboarding workspace for the Kiro demo.', 'Open demo workspace',
    );
    if (choice) await openWorkspace(context);
    return;
  }
  if (!vscode.workspace.isTrusted) throw new Error('Review and trust the CK demo workspace in Kiro before connecting.');
  if (live) {
    void vscode.window.showInformationMessage('Kiro is already connected to CK session ' + live.id + '.');
    return;
  }

  const file = path.join(demoFolder(context), '.kiro/settings/mcp.json');
  if (!(await clearManagedConfig(context, file))) {
    throw new Error('The demo workspace already has a user-managed MCP configuration.');
  }

  const root = apiRoot(vscode.workspace.getConfiguration('ckKiro').get('site'));
  const saved = await context.secrets.get(DEVICE);
  let device = saved ? JSON.parse(saved) : undefined;
  if (!device || device.root !== root || !(Date.parse(device.expiresAt) > Date.now())) {
    device = await askForEnrollment(context, root);
    if (!device) return;
  }

  const product = JSON.parse(await fs.readFile(path.join(vscode.env.appRoot, 'product.json'), 'utf8'));
  if (typeof product.version !== 'string' || !/^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(product.version)) {
    throw new Error('Could not determine this Kiro IDE version.');
  }
  const harness = { harness: HARNESS, version: product.version };
  try {
    await post(root, '/devices/' + device.id + '/heartbeat', { harnesses: [harness] }, device.token);
  } catch (error) {
    if (error.status !== 401) throw error;
    await context.secrets.delete(DEVICE);
    throw new Error('The device credential was rejected. Create a fresh code and choose Connect Kiro again.');
  }

  const reply = await post(root, '/sessions', { device_id: device.id, ...harness }, device.token);
  let relay;
  try {
    const grant = mcpGrant(reply);
    relay = await createRelay(grant);
    await writeManagedConfig(context, file, relay);
    live = {
      id: grant.id,
      async stop() {
        relay.close();
        await Promise.all([release(root, device, grant.id), clearManagedConfig(context, file)]);
      },
    };
  } catch (error) {
    relay?.close();
    if (typeof reply?.session_id === 'string' && ID.test(reply.session_id)) await release(root, device, reply.session_id);
    throw error;
  }
  void vscode.window.showInformationMessage(
    'CK connected · Kiro MCP session ' + live.id + '. Open Kiro Settings → MCP Servers → ck_gateway.',
  );
}

async function end() {
  const session = live;
  live = undefined;
  if (session) await session.stop();
}

async function forget(context) {
  await end();
  await context.secrets.delete(DEVICE);
  void vscode.window.showInformationMessage('Kiro enrollment removed from this profile. Revoke the device on the CK website.');
}

function activate(context) {
  function guarded(action) {
    return async () => {
      if (busy) return;
      if (vscode.env.uriScheme !== 'kiro') {
        void vscode.window.showErrorMessage('Open this CK demo in Kiro IDE.');
        return;
      }
      busy = true;
      try {
        await action(context);
      } catch (error) {
        void vscode.window.showErrorMessage('CK Gateway · ' + error.message);
      } finally {
        busy = false;
      }
    };
  }
  const open = guarded(openWorkspace);
  const connectKiro = guarded(connect);
  context.subscriptions.push(
    vscode.commands.registerCommand('ckKiro.workspace', open),
    vscode.commands.registerCommand('ckKiro.connect', connectKiro),
    vscode.commands.registerCommand('ckKiro.end', guarded(end)),
    vscode.commands.registerCommand('ckKiro.forget', guarded(forget)),
    vscode.window.registerUriHandler({
      handleUri(uri) {
        if (!uri.query && !uri.fragment && uri.path === '/workspace') return open();
      },
    }),
  );
}

module.exports = { activate, deactivate: end };
