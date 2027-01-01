/**
 * The /v2 and /v3 passthrough hook forwards requests to CAPI. Dashboard
 * credentials (X-API-Key) and the audit identity (X-Crowdsieve-Actor) must
 * never leave the proxy, bodies are bounded, and no spelling of the signals
 * path may reach CAPI through the hook, which applies no filter.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { gzipSync } from 'node:zlib';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { FastifyInstance } from 'fastify';
import { createProxyServer } from '../src/proxy/server.js';
import { classifyCapiUrl } from '../src/proxy/limits.js';
import { createLogger } from '../src/logging.js';
import { FilterEngine } from '../src/filters/index.js';
import type { AlertStorage } from '../src/storage/index.js';
import type { Config } from '../src/config/index.js';

const CAPI_URL = 'https://capi.example.test';
let app: FastifyInstance | undefined;

afterEach(async () => {
  await app?.close();
  app = undefined;
  vi.unstubAllGlobals();
});

describe('CAPI passthrough', () => {
  it('does not forward x-api-key or x-crowdsieve-actor', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const config = {
      proxy: { listen_port: 8080, capi_url: CAPI_URL, timeout_ms: 5000, forward_enabled: true },
      lapi_servers: [],
      storage: { type: 'sqlite', path: ':memory:', retention_days: 30 },
      logging: { level: 'silent', format: 'json' },
      filters: { mode: 'block', rules: [] },
      client_validation: { enabled: false },
    } as unknown as Config;
    app = await createProxyServer({
      config,
      filterEngine: new FilterEngine('block', []),
      storage: {} as unknown as AlertStorage,
      logger: createLogger({ level: 'silent' }),
    });

    const res = await app.inject({
      method: 'GET',
      url: '/v2/decisions/stream',
      headers: {
        authorization: 'Bearer t',
        'x-api-key': 'dashboard-secret',
        'X-Crowdsieve-Actor': 'alice',
      },
    });

    expect(res.statusCode).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`${CAPI_URL}/v2/decisions/stream`);
    const names = Object.keys(init.headers as Record<string, string>).map((h) => h.toLowerCase());
    expect(names).toContain('authorization');
    expect(names).not.toContain('x-api-key');
    expect(names).not.toContain('x-crowdsieve-actor');
  });
});

/** Full proxy server with a CAPI mock; `storeAlerts` records the batches. */
async function buildServer(proxy: Partial<Config['proxy']> = {}) {
  const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
  vi.stubGlobal('fetch', fetchMock);
  const storage = {
    storeAlerts: vi.fn(async () => ({ replicableIndices: [], stored: [] })),
    markAlertsForwarded: vi.fn(async () => undefined),
    saveBouncerMetrics: vi.fn(async () => undefined),
  };
  app = await createProxyServer({
    config: {
      proxy: {
        listen_port: 8080,
        capi_url: CAPI_URL,
        timeout_ms: 5000,
        forward_enabled: true,
        ...proxy,
      },
      lapi_servers: [],
      client_validation: { enabled: false },
    } as unknown as Config,
    filterEngine: new FilterEngine('block', []),
    storage: storage as unknown as AlertStorage,
    logger: createLogger({ level: 'silent' }),
  });
  return { server: app, fetchMock, storage };
}

describe('dashboard credentials on the dedicated LAPI routes', () => {
  it.each([
    ['/v3/signals', [{ scenario: 'x', source: { scope: 'ip', value: '203.0.113.9' } }]],
    ['/v1/usage-metrics', { remediation_components: [], log_processors: [] }],
  ])('%s does not forward them to CAPI', async (url, payload) => {
    const { server, fetchMock } = await buildServer();
    await server.inject({
      method: 'POST',
      url,
      headers: {
        authorization: 'Bearer t',
        'x-api-key': 'dashboard-secret',
        'x-crowdsieve-actor': 'alice',
      },
      payload,
    });

    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    const names = Object.keys(init.headers as Record<string, string>).map((h) => h.toLowerCase());
    expect(names).toContain('authorization');
    expect(names).not.toContain('x-api-key');
    expect(names).not.toContain('x-crowdsieve-actor');
  });
});

describe('CAPI passthrough paths', () => {
  it.each([
    '/v2/./signals',
    '/v2/x/../signals',
    '/v2/%2e/signals',
    '/v2/x/%2E%2e/signals',
    '/v2/%73ignals',
    '/v2/signals%2f',
    '/v2//signals',
    '/v2/.\\signals',
    '/v2/x\\..\\signals',
    '/v2/signals#x',
    '/v2/signals;x',
    '/v2/signals/',
    '/v2/Signals',
    '/v3/SIGNALS?a=b',
    '/v3/./usage-metrics',
    '/v3/../v2/signals',
    '/v2/../v2/signals',
  ])('never forwards %s', async (url) => {
    const { server, fetchMock } = await buildServer();
    const { port } = await server.listen({ port: 0, host: '127.0.0.1' }).then(() => {
      return server.server.address() as AddressInfo;
    });

    // Raw request: inject() and fetch() would normalise the path.
    const status = await new Promise<number | undefined>((resolve, reject) => {
      const req = http.request({ port, host: '127.0.0.1', path: url, method: 'POST' }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on('error', reject);
      req.end('[]');
    });

    expect([400, 404]).toContain(status);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('still forwards the paths CrowdSec uses', async () => {
    for (const url of [
      '/v2/watchers/login',
      '/v3/watchers',
      '/v3/watchers/enroll',
      '/v2/metrics/',
      '/v3/decisions/stream?startup=true&scenarios=a%2Fb,c',
      '/v3/decisions/sync',
    ]) {
      expect(classifyCapiUrl(url)).toBe('forward');
    }
    expect(classifyCapiUrl('/v3/signals?x=1')).toBe('own');
  });

  it('hands /v2/signals to its own route', async () => {
    const { server, storage } = await buildServer();
    const res = await server.inject({ method: 'POST', url: '/v2/signals', payload: [{}] });
    expect(res.statusCode).toBe(200);
    expect(storage.storeAlerts).toHaveBeenCalledTimes(1);
  });
});

describe('CAPI passthrough body limit', () => {
  it('refuses a 2 MiB body without contacting CAPI', async () => {
    const { server, fetchMock } = await buildServer();
    const res = await server.inject({
      method: 'POST',
      url: '/v2/watchers/login',
      payload: Buffer.alloc(2 * 1024 * 1024, 'a'),
    });
    expect(res.statusCode).toBe(413);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('counts the bytes of a chunked body, and answers before its end', async () => {
    const { server, fetchMock } = await buildServer({ max_passthrough_body_bytes: 1000 });
    await server.listen({ port: 0, host: '127.0.0.1' });
    const { port } = server.server.address() as AddressInfo;

    const status = await new Promise<number | undefined>((resolve, reject) => {
      const req = http.request(
        { port, host: '127.0.0.1', path: '/v3/watchers', method: 'POST' },
        (res) => {
          resolve(res.statusCode);
          req.destroy();
        }
      );
      req.on('error', reject);
      req.write('a'.repeat(1500)); // no content-length, never ended
    });

    expect(status).toBe(413);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('forwards a body within the limit unchanged', async () => {
    const { server, fetchMock } = await buildServer();
    const payload = JSON.stringify({ machine_id: 'm', password: 'p' });
    const res = await server.inject({ method: 'POST', url: '/v3/watchers/login', payload });
    expect(res.statusCode).toBe(200);
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(String(init.body)).toBe(payload);
  });
});

describe('LAPI-side limits', () => {
  it('rate-limits every LAPI-facing URL per client, not the dashboard API', async () => {
    const { server, fetchMock } = await buildServer({ lapi_rate_limit_max: 2 });
    const signals = () => server.inject({ method: 'POST', url: '/v3/signals', payload: [{}] });
    expect((await signals()).statusCode).toBe(200);
    expect((await server.inject({ url: '/v3/decisions/stream' })).statusCode).toBe(200);
    fetchMock.mockClear();

    const limited = await signals();
    expect(limited.statusCode).toBe(429);
    expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
    expect((await server.inject({ url: '/v3/decisions/stream' })).statusCode).toBe(429);
    expect(fetchMock).not.toHaveBeenCalled();

    expect((await server.inject({ url: '/health' })).statusCode).toBe(200);
    const other = await server.inject({
      url: '/v3/decisions/stream',
      remoteAddress: '192.0.2.7',
    });
    expect(other.statusCode).toBe(200);
  });

  it('can be disabled', async () => {
    const { server } = await buildServer({ lapi_rate_limit_max: 0 });
    for (let i = 0; i < 5; i++) {
      expect((await server.inject({ url: '/v3/decisions/stream' })).statusCode).toBe(200);
    }
  });

  const postMetrics = (server: FastifyInstance, json: string) =>
    server.inject({
      method: 'POST',
      url: '/v3/usage-metrics',
      headers: {
        authorization: 'Bearer x',
        'content-type': 'application/json',
        'content-encoding': 'gzip',
      },
      payload: gzipSync(json),
    });

  it('accepts a large gzipped usage-metrics backlog', async () => {
    const { server, storage } = await buildServer();
    const item = { name: 'dropped', value: 1, unit: 'packet', labels: { ip_type: 'ipv4' } };
    const payload = {
      remediation_components: Array.from({ length: 40 }, (_, c) => ({
        name: `fw-${c}`,
        metrics: Array.from({ length: 100 }, (_, b) => ({
          meta: { utc_now_timestamp: 1730000000 + b, window_size_seconds: 1800 },
          items: Array(10).fill(item),
        })),
      })),
    };
    expect(JSON.stringify(payload).length).toBeGreaterThan(3 * 1024 * 1024);

    const res = await postMetrics(server, JSON.stringify(payload));

    expect(res.statusCode).toBe(200);
    expect(storage.saveBouncerMetrics.mock.calls[0][0 as never]).toHaveLength(4000);
  });

  it('refuses a usage-metrics body that inflates beyond the limit', async () => {
    const { server, fetchMock, storage } = await buildServer({
      max_usage_metrics_body_bytes: 100_000,
    });
    const res = await postMetrics(server, `{"a":"${'a'.repeat(200_000)}"}`);
    expect(res.statusCode).toBe(413);
    expect(storage.saveBouncerMetrics).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('refuses a usage-metrics body made of millions of empty objects', async () => {
    const { server, storage } = await buildServer();
    const res = await postMetrics(
      server,
      `{"remediation_components":[${'{},'.repeat(700_000)}{}]}`
    );
    expect(res.statusCode).toBe(413);
    expect(storage.saveBouncerMetrics).not.toHaveBeenCalled();
  });

  it('bounds the usage-metrics bodies in progress, and frees them afterwards', async () => {
    const { server, storage } = await buildServer({ max_usage_metrics_body_bytes: 1000 });
    const body = `{"a":"${'a'.repeat(900)}"}`;
    let finish: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => (finish = resolve));
    storage.saveBouncerMetrics.mockImplementation(() => gate as Promise<undefined>);
    const withRow = `{"remediation_components":[{"name":"fw"}],"a":"${'a'.repeat(900)}"}`;

    const running = [postMetrics(server, withRow), postMetrics(server, withRow)];
    await vi.waitFor(() => expect(storage.saveBouncerMetrics).toHaveBeenCalledTimes(2));
    expect((await postMetrics(server, body)).statusCode).toBe(503);

    finish();
    for (const res of await Promise.all(running)) expect(res.statusCode).toBe(200);
    expect((await postMetrics(server, body)).statusCode).toBe(200);
    // A refused body gives its share back too.
    for (let i = 0; i < 4; i++) {
      expect((await postMetrics(server, 'a'.repeat(900))).statusCode).toBe(400);
    }
    expect((await postMetrics(server, body)).statusCode).toBe(200);
  });
});

describe('Expect: 100-continue', () => {
  it.each(['/v3/signals', '/v3/usage-metrics', '/v3/watchers/login'])(
    'is not forwarded to CAPI on %s',
    async (path) => {
      // A real CAPI: only the real fetch refuses this header.
      const capi = http.createServer((req, res) => {
        req.resume();
        req.on('end', () => res.end('{}'));
      });
      await new Promise<void>((resolve) => capi.listen(0, '127.0.0.1', resolve));
      const recordCapiFailure = vi.fn();
      const recordCapiSuccess = vi.fn();
      try {
        app = await createProxyServer({
          config: {
            proxy: {
              capi_url: `http://127.0.0.1:${(capi.address() as AddressInfo).port}`,
              timeout_ms: 5000,
              forward_enabled: true,
            },
            lapi_servers: [],
            client_validation: { enabled: false },
          } as unknown as Config,
          filterEngine: new FilterEngine('block', []),
          storage: {
            storeAlerts: async () => ({ replicableIndices: [], stored: [] }),
            markAlertsForwarded: async () => undefined,
          } as unknown as AlertStorage,
          logger: createLogger({ level: 'silent' }),
          statusService: { recordCapiFailure, recordCapiSuccess } as never,
        });
        await app.listen({ port: 0, host: '127.0.0.1' });
        const { port } = app.server.address() as AddressInfo;

        const status = await new Promise<number | undefined>((resolve, reject) => {
          const req = http.request(
            {
              port,
              host: '127.0.0.1',
              path,
              method: 'POST',
              headers: {
                expect: '100-continue',
                authorization: 'Bearer x',
                'content-type': 'application/json',
              },
            },
            (res) => {
              res.resume();
              resolve(res.statusCode);
            }
          );
          req.on('error', reject);
          req.end(path.endsWith('signals') ? '[{"scenario":"s"}]' : '{}');
        });

        expect(status).toBe(200);
        expect(recordCapiFailure).not.toHaveBeenCalled();
      } finally {
        capi.closeAllConnections();
        capi.close();
      }
    }
  );
});
