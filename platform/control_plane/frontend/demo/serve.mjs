import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { createServer } from 'vite';

const root = fileURLToPath(new URL('../', import.meta.url));
const backend = new URL(process.argv[2]);
if (backend.origin !== `http://127.0.0.1:${backend.port}` || !backend.port ||
    backend.href !== `${backend.origin}/`) {
  throw new Error('Expected the loopback URL of the synthetic coding API');
}
const identities = { developer: 'synthetic-developer', operator: 'synthetic-operator' };
const codingRoutes = '/api/v1/govern/coding';
const server = await createServer({
  root,
  configFile: false,
  plugins: [react(), {
    name: 'coding-demo-persona',
    configureServer(vite) {
      vite.middlewares.use((request, response, next) => {
        if (!request.url?.startsWith(codingRoutes)) return next();
        const role = request.headers['x-ck-demo-role'];
        const host = `http://${request.headers.host}`;
        if (typeof role !== 'string' || !Object.hasOwn(identities, role) ||
            (request.headers.origin && request.headers.origin !== host)) {
          response.writeHead(403).end();
          return;
        }
        request.headers.authorization = `Bearer ${identities[role]}`;
        next();
      });
    },
  }],
  define: { 'import.meta.env.VITE_API_URL': '""' },
  resolve: { alias: { '@': path.join(root, 'src') } },
  server: {
    host: '127.0.0.1',
    port: Number(process.argv[3] ?? 4317),
    strictPort: true,
    cors: false,
    proxy: { [codingRoutes]: backend.origin },
  },
});
await server.listen();
const address = server.httpServer.address();
console.log(`http://127.0.0.1:${address.port}/demo/`);
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.once(signal, async () => {
    await server.close();
    process.exit(0);
  });
}
