/**
 * Tests for the POST /v1/usage-metrics interception route and the bouncer
 * metrics storage round-trip.
 *
 * Covers:
 * - Route persists per-bouncer rows from a typical CrowdSec payload, then
 *   forwards the same body to CAPI when forwarding is enabled.
 * - Missing Authorization is rejected with 401.
 * - With `forward_enabled=false` the row is still persisted but no fetch
 *   to CAPI is made (test mode).
 * - When CAPI returns a 5xx, the row is still persisted and the response
 *   status reflects CAPI's status.
 * - Storage round-trip (saveBouncerMetrics + getBouncerMetrics with filters,
 *   getBouncerNames, cleanupBouncerMetrics, getStats.blockedRequests).
 */
import { describe, it, expect, beforeEach, afterEach, beforeAll, vi } from 'vitest';
import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import Fastify, { type FastifyInstance } from 'fastify';
import { TypeBoxTypeProvider } from '@fastify/type-provider-typebox';
import * as schema from '../src/db/schema.js';
import { createStorage, type AlertStorage, type NewBouncerMetric } from '../src/storage/index.js';
import type { Config } from '../src/config/index.js';
import { createLogger } from '../src/logging.js';
import { buildRowsFromPayload, MAX_ROWS_PER_PAYLOAD } from '../src/metrics/parse.js';

let sqlite: Database.Database;

function setupTestDatabase() {
  sqlite = new Database(':memory:');
  sqlite.pragma('journal_mode = WAL');
  sqlite.pragma('foreign_keys = ON');

  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      uuid TEXT,
      machine_id TEXT,
      scenario TEXT NOT NULL DEFAULT '',
      scenario_hash TEXT,
      scenario_version TEXT,
      message TEXT,
      events_count INTEGER,
      capacity INTEGER,
      leakspeed TEXT,
      start_at TEXT,
      stop_at TEXT,
      created_at TEXT,
      received_at TEXT NOT NULL DEFAULT (datetime('now')),
      simulated INTEGER DEFAULT 0,
      remediation INTEGER DEFAULT 0,
      has_decisions INTEGER DEFAULT 0,
      replicated INTEGER DEFAULT 0,
      source_scope TEXT,
      source_value TEXT,
      source_ip TEXT,
      source_range TEXT,
      source_as_number TEXT,
      source_as_name TEXT,
      source_cn TEXT,
      geo_country_code TEXT,
      geo_country_name TEXT,
      geo_city TEXT,
      geo_region TEXT,
      geo_latitude REAL,
      geo_longitude REAL,
      geo_timezone TEXT,
      geo_isp TEXT,
      geo_org TEXT,
      filtered INTEGER DEFAULT 0,
      filter_reasons TEXT,
      filter_rules TEXT,
      forwarded_to_capi INTEGER DEFAULT 0,
      forwarded_at TEXT,
      local_audit INTEGER DEFAULT 0,
      actor TEXT,
      audit_server TEXT,
      audit_type TEXT,
      audit_duration TEXT,
      raw_json TEXT
    );
    CREATE TABLE IF NOT EXISTS bouncers (
      lapi_server_name TEXT NOT NULL,
      bouncer_name TEXT NOT NULL,
      component_kind TEXT NOT NULL,
      bouncer_type TEXT,
      os_name TEXT,
      os_version TEXT,
      version TEXT,
      first_seen_at INTEGER NOT NULL,
      last_seen_at INTEGER NOT NULL,
      PRIMARY KEY (lapi_server_name, bouncer_name, component_kind)
    );
    CREATE TABLE IF NOT EXISTS bouncer_metrics (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      lapi_server_name TEXT NOT NULL,
      component_kind TEXT NOT NULL,
      bouncer_name TEXT NOT NULL,
      active_decisions INTEGER,
      processed_items INTEGER,
      dropped_items INTEGER,
      bytes_processed INTEGER,
      collected_at INTEGER NOT NULL,
      metrics_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_bouncer_metrics_server_collected
      ON bouncer_metrics(lapi_server_name, collected_at);
    CREATE INDEX IF NOT EXISTS idx_bouncer_metrics_bouncer_collected
      ON bouncer_metrics(bouncer_name, collected_at);
    CREATE UNIQUE INDEX IF NOT EXISTS bouncer_metrics_unique
      ON bouncer_metrics(lapi_server_name, bouncer_name, component_kind, collected_at);
  `);
}

vi.mock('../src/db/index.js', () => ({
  getDatabaseContext: () => {
    const db = drizzle(sqlite, { schema });
    return { db, schema, isPostgres: false };
  },
}));

function createMockConfig(over: Partial<Config> = {}): Config {
  const base: Config = {
    proxy: {
      listen_port: 8080,
      capi_url: 'https://capi.example.test',
      timeout_ms: 5000,
      forward_enabled: true,
    },
    lapi_servers: [],
    storage: { type: 'sqlite', path: ':memory:', retention_days: 30 },
    logging: { level: 'silent', format: 'json' },
    filters: { mode: 'block', rules: [] },
    client_validation: {
      enabled: false,
      cache_ttl_seconds: 604800,
      cache_ttl_error_seconds: 3600,
      validation_timeout_ms: 5000,
      max_memory_entries: 1000,
      fail_closed: false,
    },
    analyzers: {
      enabled: false,
      config_dir: './config/analyzers.d',
      default_interval: '3h',
      default_lookback: '3h',
      default_targets: 'all',
      whitelist: [],
      sources: {},
    },
    bouncer_metrics: { retention_days: 30 },
  };
  // Shallow merge per top-level key (sufficient for the few overrides we use).
  return { ...base, ...over };
}

function makeUsageMetricsPayload() {
  return {
    remediation_components: [
      {
        name: 'firewall-bouncer-1',
        type: 'firewall-bouncer',
        os: { name: 'linux', version: '12' },
        version: '0.1.0',
        metrics: [
          { name: 'active_decisions', value: 42, labels: { ip_type: 'ipv4' } },
          { name: 'active_decisions', value: 8, labels: { ip_type: 'ipv6' } },
          { name: 'dropped', value: 100, labels: {} },
          { name: 'processed', value: 500, labels: {} },
          { name: 'bytes', value: 1024, labels: {} },
          { name: 'unknown_metric', value: 7, labels: {} },
        ],
      },
    ],
    log_processors: [
      {
        name: 'lp-1',
        type: 'crowdsec',
        os: { name: 'linux', version: '12' },
        version: '1.6.0',
        // Wrapped form: items[] inside the metrics[] block (current LP shape).
        metrics: [{ items: [{ name: 'processed', value: 999, labels: {} }] }],
      },
    ],
  };
}

/**
 * Build a CrowdSec-style JWT (signature ignored — we only decode the payload).
 * Header is fixed; payload is whatever the caller passes.
 */
function makeJwt(payload: Record<string, unknown>): string {
  const b64u = (obj: unknown) =>
    Buffer.from(JSON.stringify(obj))
      .toString('base64')
      .replace(/=+$/, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');
  return `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(payload)}.signature`;
}

async function buildApp(config: Config, storage: AlertStorage): Promise<FastifyInstance> {
  const app = Fastify({ logger: false }).withTypeProvider<TypeBoxTypeProvider>();
  app.setSchemaErrorFormatter((errors, dataVar) => {
    const first = errors[0];
    const path = first?.instancePath || '';
    const message = first?.message || 'Invalid request';
    const err = new Error(`${dataVar}${path} ${message}`.trim()) as Error & {
      statusCode?: number;
    };
    err.statusCode = 400;
    return err;
  });
  app.decorate('config', config);
  app.decorate('storage', storage);
  app.decorate('proxyLogger', createLogger({ level: 'silent' }));
  app.decorate('clientValidator', undefined);
  app.decorate('replicationService', undefined);
  // filterEngine is required by the FastifyInstance type but not used by this route.
  app.decorate('filterEngine', {} as unknown);
  await app.register(import('../src/proxy/routes/usage-metrics.js'));
  await app.ready();
  return app;
}

describe('POST /v1/usage-metrics route', () => {
  let storage: AlertStorage;
  let app: FastifyInstance;
  let originalFetch: typeof fetch;

  beforeAll(() => {
    process.env.DASHBOARD_API_KEY = 'test-key-usage-metrics';
  });

  beforeEach(() => {
    setupTestDatabase();
    storage = createStorage();
    originalFetch = global.fetch;
  });

  afterEach(async () => {
    global.fetch = originalFetch;
    await app?.close();
    sqlite.close();
    vi.restoreAllMocks();
  });

  it('persists rows and forwards to CAPI on successful relay', async () => {
    const fetchMock = vi.fn(async (url: string | URL) => {
      const u = typeof url === 'string' ? url : url.toString();
      expect(u).toBe('https://capi.example.test/v1/usage-metrics');
      return new Response(JSON.stringify({}), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    global.fetch = fetchMock as unknown as typeof fetch;

    app = await buildApp(createMockConfig(), storage);
    const token = makeJwt({ id: 'lapi-machine-A', exp: 9_999_999_999 });

    const res = await app.inject({
      method: 'POST',
      url: '/v1/usage-metrics',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      payload: makeUsageMetricsPayload(),
    });

    expect(res.statusCode).toBe(200);
    expect(fetchMock).toHaveBeenCalledOnce();

    const rows = await storage.getBouncerMetrics({});
    expect(rows).toHaveLength(2);

    const remediation = rows.find((r) => r.componentKind === 'remediation');
    const logProc = rows.find((r) => r.componentKind === 'log_processor');

    // Hot counters from a real-shaped payload
    expect(remediation?.bouncerName).toBe('firewall-bouncer-1');
    expect(remediation?.lapiServerName).toBe('lapi-machine-A');
    expect(remediation?.activeDecisions).toBe(50); // 42 + 8 summed across labels
    expect(remediation?.processedItems).toBe(500);
    expect(remediation?.droppedItems).toBe(100);
    expect(remediation?.bytesProcessed).toBe(1024);

    // Wrapped form (`metrics[].items[]`) is also unwrapped correctly.
    expect(logProc?.bouncerName).toBe('lp-1');
    expect(logProc?.processedItems).toBe(999);
  });

  it('rejects requests without Authorization with 401', async () => {
    const fetchMock = vi.fn();
    global.fetch = fetchMock as unknown as typeof fetch;

    app = await buildApp(createMockConfig(), storage);

    const res = await app.inject({
      method: 'POST',
      url: '/v1/usage-metrics',
      headers: { 'Content-Type': 'application/json' },
      payload: makeUsageMetricsPayload(),
    });

    expect(res.statusCode).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
    const rows = await storage.getBouncerMetrics({});
    expect(rows).toHaveLength(0);
  });

  it('refuses a missing Authorization before looking at the body', async () => {
    app = await buildApp(createMockConfig(), storage);
    const res = await app.inject({
      method: 'POST',
      url: '/v1/usage-metrics',
      headers: { 'Content-Type': 'application/json' },
      payload: '{not json',
    });
    expect(res.statusCode).toBe(401);
  });

  it('forwards to the path of the route, however the URL is written', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    global.fetch = fetchMock as unknown as typeof fetch;
    app = await buildApp(createMockConfig(), storage);

    const res = await app.inject({
      method: 'POST',
      url: '/v1/%75sage-metrics?a=b',
      headers: { Authorization: 'Bearer x' },
      payload: {},
    });

    expect(res.statusCode).toBe(200);
    expect(fetchMock.mock.calls[0][0 as never]).toBe(
      'https://capi.example.test/v1/usage-metrics?a=b'
    );
  });

  it('maps JWT machine_id to friendly LAPI server name via source_machine_ids', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    global.fetch = fetchMock as unknown as typeof fetch;

    const cfg = createMockConfig({
      lapi_servers: [
        {
          name: 'sso',
          url: 'http://lapi-sso.example.test',
          api_key: 'key1',
          source_machine_ids: ['hex-machine-id-here'],
          replicate_decisions: false,
        },
      ],
    });
    app = await buildApp(cfg, storage);

    const token = makeJwt({ id: 'hex-machine-id-here', exp: 9_999_999_999 });
    const res = await app.inject({
      method: 'POST',
      url: '/v1/usage-metrics',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      payload: makeUsageMetricsPayload(),
    });

    expect(res.statusCode).toBe(200);
    const rows = await storage.getBouncerMetrics({});
    expect(rows.length).toBeGreaterThan(0);
    // All rows must be tagged with the friendly name, not the raw machine_id.
    expect(rows.every((r) => r.lapiServerName === 'sso')).toBe(true);
  });

  it('falls back to raw machine_id when no source_machine_ids match', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    global.fetch = fetchMock as unknown as typeof fetch;

    const cfg = createMockConfig({
      lapi_servers: [
        {
          name: 'other-server',
          url: 'http://lapi-other.example.test',
          api_key: 'key2',
          source_machine_ids: ['different-machine-id'],
          replicate_decisions: false,
        },
      ],
    });
    app = await buildApp(cfg, storage);

    const token = makeJwt({ id: 'unmatched-machine-id', exp: 9_999_999_999 });
    const res = await app.inject({
      method: 'POST',
      url: '/v1/usage-metrics',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      payload: makeUsageMetricsPayload(),
    });

    expect(res.statusCode).toBe(200);
    const rows = await storage.getBouncerMetrics({});
    expect(rows.length).toBeGreaterThan(0);
    // Falls back to the raw JWT id when no mapping exists.
    expect(rows.every((r) => r.lapiServerName === 'unmatched-machine-id')).toBe(true);
  });

  it('persists rows but does not forward when forward_enabled=false', async () => {
    const fetchMock = vi.fn();
    global.fetch = fetchMock as unknown as typeof fetch;

    const cfg = createMockConfig();
    cfg.proxy.forward_enabled = false;
    app = await buildApp(cfg, storage);

    const token = makeJwt({ id: 'lapi-test-mode' });
    const res = await app.inject({
      method: 'POST',
      url: '/v1/usage-metrics',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      payload: makeUsageMetricsPayload(),
    });

    expect(res.statusCode).toBe(201);
    expect(fetchMock).not.toHaveBeenCalled();

    const rows = await storage.getBouncerMetrics({});
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.every((r) => r.lapiServerName === 'lapi-test-mode')).toBe(true);
  });

  it('persists rows and surfaces upstream status when CAPI returns 502', async () => {
    const fetchMock = vi.fn(async () => new Response('upstream down', { status: 502 }));
    global.fetch = fetchMock as unknown as typeof fetch;

    app = await buildApp(createMockConfig(), storage);
    const token = makeJwt({ id: 'lapi-with-bad-capi' });
    const res = await app.inject({
      method: 'POST',
      url: '/v1/usage-metrics',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      payload: makeUsageMetricsPayload(),
    });

    expect(res.statusCode).toBe(502);
    expect(fetchMock).toHaveBeenCalledOnce();

    // Persistence happens BEFORE forwarding — so a CAPI outage cannot drop
    // metrics. This is the documented ordering in usage-metrics.ts.
    const rows = await storage.getBouncerMetrics({});
    expect(rows.length).toBeGreaterThan(0);
  });
});

describe('buildRowsFromPayload (parser)', () => {
  it('handles flat metrics[] form', () => {
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              { name: 'dropped', value: 5 },
              { name: 'processed', value: 10 },
            ],
          },
        ],
      },
      1000
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].droppedItems).toBe(5);
    expect(rows[0].processedItems).toBe(10);
  });

  it('handles wrapped metrics[].items[] form', () => {
    const rows = buildRowsFromPayload(
      'srv1',
      {
        log_processors: [
          {
            name: 'lp',
            metrics: [{ items: [{ name: 'processed', value: 7 }] }],
          },
        ],
      },
      1000
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].processedItems).toBe(7);
  });

  it('skips components without a name', () => {
    const rows = buildRowsFromPayload(
      'srv1',
      { remediation_components: [{ metrics: [{ name: 'dropped', value: 1 }] }] },
      1000
    );
    expect(rows).toHaveLength(0);
  });

  it('block form emits one row per block', () => {
    // Two blocks: each block becomes its own row keyed by its timestamp.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              {
                meta: { utc_now_timestamp: 1730123456, window_size_seconds: 900 },
                items: [{ name: 'dropped', value: 100, labels: { ip_type: 'ipv4' } }],
              },
              {
                meta: { utc_now_timestamp: 1730125256, window_size_seconds: 900 },
                items: [{ name: 'dropped', value: 250, labels: { ip_type: 'ipv4' } }],
              },
            ],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(2);
    expect(rows[0].droppedItems).toBe(100);
    expect(rows[0].collectedAt).toBe(1730123456 * 1000);
    expect(rows[1].droppedItems).toBe(250);
    expect(rows[1].collectedAt).toBe(1730125256 * 1000);
  });

  it('block form sums per-label items within a block (single block)', () => {
    // One block with two dropped items for different labels → total 250.
    // Within ONE block, per-label items always sum.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              {
                meta: { utc_now_timestamp: 1730123456 },
                items: [
                  { name: 'dropped', value: 200, labels: { ip_type: 'ipv4' } },
                  { name: 'dropped', value: 50, labels: { ip_type: 'ipv6' } },
                ],
              },
            ],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].droppedItems).toBe(250);
  });

  it('blocks without meta get unique synthetic timestamps', () => {
    // Two blocks without meta. Each becomes its own row with a synthetic
    // collectedAt derived from the fallback + block index.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              { items: [{ name: 'dropped', value: 100, labels: {} }] },
              { items: [{ name: 'dropped', value: 200, labels: {} }] },
            ],
          },
        ],
      },
      5000
    );
    expect(rows).toHaveLength(2);
    expect(rows[0].droppedItems).toBe(100);
    expect(rows[0].collectedAt).toBe(5000); // fallback + index 0
    expect(rows[1].droppedItems).toBe(200);
    expect(rows[1].collectedAt).toBe(5001); // fallback + index 1
  });

  it('per-label items within a block are summed into one row', () => {
    // One block with two dropped items for different labels → total 250 in one row.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              {
                meta: { utc_now_timestamp: 1730123456 },
                items: [
                  { name: 'dropped', value: 200, labels: { ip_type: 'ipv4' } },
                  { name: 'dropped', value: 50, labels: { ip_type: 'ipv6' } },
                ],
              },
            ],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].droppedItems).toBe(250);
  });

  it('each block carries its own counters independently (two blocks → two rows)', () => {
    // Block 1: dropped=100, active_decisions=10
    // Block 2: dropped=200, active_decisions=15
    // Each block is stored as its own row — counters are NOT summed or shared.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              {
                meta: { utc_now_timestamp: 1730123456, window_size_seconds: 900 },
                items: [
                  { name: 'dropped', value: 100, labels: {} },
                  { name: 'active_decisions', value: 10, labels: {} },
                ],
              },
              {
                meta: { utc_now_timestamp: 1730125256, window_size_seconds: 900 },
                items: [
                  { name: 'dropped', value: 200, labels: {} },
                  { name: 'active_decisions', value: 15, labels: {} },
                ],
              },
            ],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(2);
    expect(rows[0].droppedItems).toBe(100);
    expect(rows[0].activeDecisions).toBe(10);
    expect(rows[1].droppedItems).toBe(200);
    expect(rows[1].activeDecisions).toBe(15);
  });

  it('canonicalizes bouncer name by stripping trailing @<ipv4>', () => {
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw-bouncer-1@172.22.0.3',
            metrics: [{ name: 'dropped', value: 5 }],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].bouncerName).toBe('fw-bouncer-1');
  });

  it('canonicalizes bouncer name by stripping trailing @<ipv6>', () => {
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          { name: 'svc@2001:db8::1', metrics: [{ name: 'dropped', value: 1 }] },
          { name: 'svc@[fe80::1]', metrics: [{ name: 'dropped', value: 1 }] },
        ],
      },
      0
    );
    expect(rows.map((r) => r.bouncerName)).toEqual(['svc', 'svc']);
  });

  it('leaves names without an IP suffix untouched', () => {
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          { name: 'plain-bouncer', metrics: [{ name: 'dropped', value: 1 }] },
          { name: 'svc@hostname', metrics: [{ name: 'dropped', value: 1 }] },
        ],
      },
      0
    );
    expect(rows.map((r) => r.bouncerName)).toEqual(['plain-bouncer', 'svc@hostname']);
  });

  it('empty blocks are skipped', () => {
    // A block with items:[] is a fresh-registration placeholder — do not emit a row.
    // Only the block that has actual items should produce a row.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              { meta: { utc_now_timestamp: 1730123456 }, items: [] },
              { meta: { utc_now_timestamp: 1730125256 }, items: [{ name: 'dropped', value: 7 }] },
            ],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].droppedItems).toBe(7);
    expect(rows[0].collectedAt).toBe(1730125256 * 1000);
  });

  // ── Unit-filter tests (byte exclusion) ─────────────────────────────────────

  it('excludes byte-unit items from droppedItems and processedItems', () => {
    // Real firewall bouncer payload: same name, three units.
    // Only packet + request are countable items; bytes are bandwidth.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              {
                meta: { utc_now_timestamp: 1730123456 },
                items: [
                  { name: 'dropped', value: 1000, unit: 'byte' },
                  { name: 'dropped', value: 5, unit: 'packet' },
                  { name: 'dropped', value: 2, unit: 'request' },
                  { name: 'processed', value: 99999, unit: 'byte' },
                  { name: 'processed', value: 10, unit: 'packet' },
                  { name: 'processed', value: 3, unit: 'request' },
                ],
              },
            ],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(1);
    // packet + request only; bytes excluded
    expect(rows[0].droppedItems).toBe(7); // 5 + 2
    expect(rows[0].processedItems).toBe(13); // 10 + 3
  });

  it('droppedItems is 0 when only byte-unit dropped items are present', () => {
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              {
                meta: { utc_now_timestamp: 1730123456 },
                items: [{ name: 'dropped', value: 99999, unit: 'byte' }],
              },
            ],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].droppedItems).toBe(0);
  });

  it('items without a unit field are treated as countable (legacy back-compat)', () => {
    // Legacy/test data never set unit — those items must still sum normally.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              { name: 'dropped', value: 42 },
              { name: 'processed', value: 100 },
            ],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].droppedItems).toBe(42);
    expect(rows[0].processedItems).toBe(100);
  });

  it('active_decisions are unaffected by the byte-unit filter', () => {
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              {
                meta: { utc_now_timestamp: 1730123456 },
                items: [
                  { name: 'active_decisions', value: 20, unit: 'ip' },
                  { name: 'dropped', value: 5000, unit: 'byte' },
                  { name: 'dropped', value: 3, unit: 'packet' },
                ],
              },
            ],
          },
        ],
      },
      0
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].activeDecisions).toBe(20);
    expect(rows[0].droppedItems).toBe(3);
  });

  // ── End unit-filter tests ───────────────────────────────────────────────────

  it('emits a registration-only row for components with no usable items', () => {
    // Bouncers like LemonLDAP-NG / libwww-perl register with the LAPI and pull
    // decisions, but never POST usage-metrics. CrowdSec still includes them in
    // each relay with `metrics: []`. We must keep them visible (one row with
    // all-zero counters and metricsJson='[]') so the dashboard lists them.
    // The homepage SUM filters on `metrics_json != '[]'` to exclude them.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          { name: 'just-registered', metrics: [] },
          { name: 'has-empty-block', metrics: [{ items: [] }] },
          { name: 'has-data', metrics: [{ items: [{ name: 'dropped', value: 7 }] }] },
        ],
      },
      0
    );
    expect(rows).toHaveLength(3);
    const byName = Object.fromEntries(rows.map((r) => [r.bouncerName, r]));
    expect(byName['just-registered'].droppedItems).toBe(0);
    expect(byName['just-registered'].metricsJson).toBe('[]');
    expect(byName['has-empty-block'].droppedItems).toBe(0);
    expect(byName['has-empty-block'].metricsJson).toBe('[]');
    expect(byName['has-data'].droppedItems).toBe(7);
  });

  it('flat form still works (legacy back-compat)', () => {
    // Legacy payload: metrics is a flat array of items with top-level name/value.
    const rows = buildRowsFromPayload(
      'srv1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [
              { name: 'dropped', value: 42 },
              { name: 'processed', value: 100 },
            ],
          },
        ],
      },
      9000
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].droppedItems).toBe(42);
    expect(rows[0].processedItems).toBe(100);
    expect(rows[0].collectedAt).toBe(9000);
  });
});

describe('buildRowsFromPayload on malformed components', () => {
  const now = 1762862400000;
  it.each([
    { remediation_components: [null] },
    { log_processors: [null, 3, 'x'] },
    { remediation_components: [{ name: 1 }] },
    { remediation_components: [{ name: { a: 1 } }] },
    { remediation_components: {} },
    { log_processors: 1 },
  ])('does not throw on %j', (payload) => {
    expect(() => buildRowsFromPayload('lapi-1', payload as never, now)).not.toThrow();
    expect(buildRowsFromPayload('lapi-1', payload as never, now)).toEqual([]);
  });

  it('keeps the valid components next to a malformed one', () => {
    const rows = buildRowsFromPayload(
      'lapi-1',
      { remediation_components: [null, { name: 'fw', metrics: [] }] } as never,
      now
    );
    expect(rows.map((r) => r.bouncerName)).toEqual(['fw']);
  });
});

describe('buildRowsFromPayload timestamp validation', () => {
  const now = 1762862400000;

  const rowsFor = (ts: number) =>
    buildRowsFromPayload(
      'lapi-1',
      {
        remediation_components: [
          {
            name: 'fw',
            metrics: [{ items: [{ name: 'dropped', value: 1 }], meta: { utc_now_timestamp: ts } }],
          },
        ],
      },
      now
    );

  it.each([-1e306, 1e306, 1e300, -1])(
    'falls back to a safe collectedAt for utc_now_timestamp %s',
    (ts) => {
      const rows = rowsFor(ts);
      expect(rows).toHaveLength(1);
      expect(Number.isSafeInteger(rows[0].collectedAt)).toBe(true);
      expect(rows[0].collectedAt).toBe(now);
    }
  );

  it('rounds a fractional utc_now_timestamp', () => {
    const rows = rowsFor(1730123456.7891);
    expect(rows).toHaveLength(1);
    expect(rows[0].collectedAt).toBe(1730123456789);
    expect(Number.isSafeInteger(rows[0].collectedAt)).toBe(true);
  });
});

describe('buildRowsFromPayload bounds', () => {
  const NOW = Date.now();
  const rowFor = (items: unknown[], ts?: number) =>
    buildRowsFromPayload(
      'lapi-1',
      {
        remediation_components: [
          { name: 'fw', metrics: [{ items, meta: { utc_now_timestamp: ts } }] as never },
        ],
      },
      NOW
    )[0];

  it('refuses a timestamp in the future, except for a small clock skew', () => {
    const items = [{ name: 'dropped', value: 1 }];
    expect(rowFor(items, NOW / 1000 + 365 * 86400).collectedAt).toBe(NOW);
    expect(rowFor(items, NOW / 1000 + 3600).collectedAt).toBe(NOW);
    expect(rowFor(items, Math.floor(NOW / 1000) + 60).collectedAt).toBe(
      (Math.floor(NOW / 1000) + 60) * 1000
    );
  });

  it('ignores negative and fractional counters, and caps the totals', () => {
    const row = rowFor([
      { name: 'dropped', value: -5 },
      { name: 'dropped', value: 0.5 },
      { name: 'dropped', value: 7 },
      { name: 'processed', value: 2_000_000_000 },
      { name: 'processed', value: 2_000_000_000 },
      { name: 'bytes', value: 5_000_000_000 },
    ]);
    expect(row.droppedItems).toBe(7);
    expect(row.processedItems).toBe(2_147_483_647);
    // More than int4 is a plausible byte count.
    expect(row.bytesProcessed).toBe(5_000_000_000);
  });

  it('parses a hostile bouncer name in linear time', () => {
    const start = performance.now();
    const rows = buildRowsFromPayload(
      'lapi-1',
      { remediation_components: [{ name: '@['.repeat(100_000), version: 'v'.repeat(1000) }] },
      NOW
    );
    // The former regex needed more than 10 s.
    expect(performance.now() - start).toBeLessThan(1000);
    expect(rows[0].bouncerName).toHaveLength(256);
    expect(rows[0].version).toHaveLength(256);
  });

  it('caps the number of rows of one payload', () => {
    const block = { items: [{ name: 'dropped', value: 1 }] };
    const rows = buildRowsFromPayload(
      'lapi-1',
      {
        remediation_components: [
          { name: 'a', metrics: Array(MAX_ROWS_PER_PAYLOAD - 1).fill(block) },
          { name: 'b', metrics: Array(10).fill(block) },
        ],
      },
      NOW
    );
    expect(rows).toHaveLength(MAX_ROWS_PER_PAYLOAD);
  });
});

describe('buildRowsFromPayload bouncer name canonicalization', () => {
  const nameOf = (name: string) =>
    buildRowsFromPayload('lapi-1', { remediation_components: [{ name }] }, 1762862400000).map(
      (r) => r.bouncerName
    );

  it('never yields an empty bouncer name', () => {
    for (const n of ['@1.2.3.4', '@[::1]', '@cafe', '@::']) {
      for (const b of nameOf(n)) expect(b).not.toBe('');
    }
  });

  it('only strips an IP address suffix', () => {
    expect(nameOf('fw@172.17.0.2')).toEqual(['fw']);
    expect(nameOf('nginx@[2001:db8::1]')).toEqual(['nginx']);
    expect(nameOf('bouncer@cafe')).toEqual(['bouncer@cafe']);
    expect(nameOf('fw@12')).toEqual(['fw@12']);
  });
});

describe('buildRowsFromPayload metadata columns', () => {
  it('keeps only strings in the metadata fields', () => {
    const rows = buildRowsFromPayload(
      'lapi-1',
      {
        log_processors: [
          { name: 'x', type: 1, version: { v: 1 }, os: { name: [null], version: true } },
        ],
      } as never,
      1762862400000
    );
    for (const r of rows)
      for (const k of ['bouncerType', 'osName', 'osVersion', 'version'] as const)
        expect(r[k] === null || typeof r[k] === 'string').toBe(true);
  });

  it('keeps valid string metadata', () => {
    const rows = buildRowsFromPayload(
      'lapi-1',
      {
        remediation_components: [
          { name: 'fw', type: 'firewall', version: '0.1.0', os: { name: 'linux', version: '12' } },
        ],
      },
      1762862400000
    );
    expect(rows[0]).toMatchObject({
      bouncerType: 'firewall',
      osName: 'linux',
      osVersion: '12',
      version: '0.1.0',
    });
  });

  it('ignores a non-object os', () => {
    const rows = buildRowsFromPayload(
      'lapi-1',
      { remediation_components: [{ name: 'fw', os: 'linux' }] } as never,
      1762862400000
    );
    expect(rows[0].osName).toBeNull();
    expect(rows[0].osVersion).toBeNull();
  });
});

describe('Bouncer metrics storage', () => {
  let storage: AlertStorage;

  beforeEach(() => {
    setupTestDatabase();
    storage = createStorage();
  });

  afterEach(() => {
    sqlite.close();
  });

  function makeRow(over: Partial<NewBouncerMetric> = {}): NewBouncerMetric {
    return {
      lapiServerName: 'srv1',
      componentKind: 'remediation',
      bouncerName: 'fw-1',
      bouncerType: 'firewall-bouncer',
      osName: 'linux',
      osVersion: '12',
      version: '0.1.0',
      activeDecisions: 10,
      processedItems: 100,
      droppedItems: 5,
      bytesProcessed: 2048,
      collectedAt: Date.now(),
      metricsJson: '[{"name":"dropped","value":5}]',
      ...over,
    };
  }

  it('round-trips saveBouncerMetrics and getBouncerMetrics with filters', async () => {
    const now = Date.now();
    await storage.saveBouncerMetrics([
      makeRow({ lapiServerName: 'srv1', bouncerName: 'b1', collectedAt: now - 5000 }),
      makeRow({ lapiServerName: 'srv1', bouncerName: 'b2', collectedAt: now - 2000 }),
      makeRow({ lapiServerName: 'srv2', bouncerName: 'b1', collectedAt: now - 1000 }),
    ]);

    const all = await storage.getBouncerMetrics({});
    expect(all).toHaveLength(3);
    // Newest first
    expect(all[0].collectedAt).toBeGreaterThanOrEqual(all[1].collectedAt);

    const onlySrv1 = await storage.getBouncerMetrics({ lapiServerName: 'srv1' });
    expect(onlySrv1).toHaveLength(2);
    expect(onlySrv1.every((r) => r.lapiServerName === 'srv1')).toBe(true);

    const onlyB1 = await storage.getBouncerMetrics({ bouncerName: 'b1' });
    expect(onlyB1).toHaveLength(2);
    expect(onlyB1.every((r) => r.bouncerName === 'b1')).toBe(true);

    const since = await storage.getBouncerMetrics({ since: now - 2500 });
    expect(since).toHaveLength(2);

    const limited = await storage.getBouncerMetrics({ limit: 1 });
    expect(limited).toHaveLength(1);
  });

  it('saveBouncerMetrics handles large batches (>500 rows) without exceeding SQLite variable limit', async () => {
    const now = Date.now();
    const rows = Array.from({ length: 1500 }, (_, i) =>
      makeRow({ bouncerName: `b${i}`, collectedAt: now - i })
    );
    await expect(storage.saveBouncerMetrics(rows)).resolves.toBeUndefined();
    const all = await storage.getBouncerMetrics({ limit: 2000 });
    expect(all).toHaveLength(1500);
  });

  it('getBouncerNames returns distinct (server, bouncer) tuples', async () => {
    const now = Date.now();
    await storage.saveBouncerMetrics([
      makeRow({ lapiServerName: 'srv1', bouncerName: 'b1', collectedAt: now }),
      makeRow({ lapiServerName: 'srv1', bouncerName: 'b1', collectedAt: now - 1000 }),
      makeRow({ lapiServerName: 'srv2', bouncerName: 'b1', collectedAt: now }),
      makeRow({ lapiServerName: 'srv1', bouncerName: 'b2', collectedAt: now }),
    ]);

    const names = await storage.getBouncerNames();
    expect(names).toHaveLength(3);
    const keys = names.map((n) => `${n.lapiServerName}::${n.bouncerName}`).sort();
    expect(keys).toEqual(['srv1::b1', 'srv1::b2', 'srv2::b1']);
  });

  it('getBouncerNames dedupes a bouncer that appears under both componentKinds', async () => {
    const now = Date.now();
    // Same (lapi, bouncer) under remediation AND log_processor — common for
    // hybrid crowdsec agents. The registry stores both rows; getBouncerNames
    // must collapse them to a single entry for the dashboard.
    await storage.saveBouncerMetrics([
      makeRow({
        lapiServerName: 'srv1',
        bouncerName: 'hybrid',
        componentKind: 'remediation',
        bouncerType: 'fw',
        collectedAt: now,
      }),
      makeRow({
        lapiServerName: 'srv1',
        bouncerName: 'hybrid',
        componentKind: 'log_processor',
        bouncerType: null,
        collectedAt: now,
      }),
    ]);

    const names = await storage.getBouncerNames();
    expect(names).toHaveLength(1);
    expect(names[0].bouncerName).toBe('hybrid');
    // MAX(bouncerType) keeps the non-null one.
    expect(names[0].bouncerType).toBe('fw');
  });

  it('getBouncerNames exposes lastSeenAt, version and OS from the latest report', async () => {
    const now = Date.now();
    await storage.saveBouncerMetrics([
      makeRow({
        bouncerName: 'fw',
        collectedAt: now - 5000,
        version: '1.0.0',
        osName: 'Linux',
        osVersion: 'Debian 11',
      }),
      makeRow({
        bouncerName: 'fw',
        collectedAt: now,
        version: '1.6.4',
        osName: 'Linux',
        osVersion: 'Debian 12',
      }),
      // Registration-only bouncer: nothing known besides its name.
      makeRow({
        bouncerName: 'bare',
        collectedAt: now - 60_000,
        version: null,
        osName: null,
        osVersion: null,
      }),
    ]);

    const names = await storage.getBouncerNames();
    const fw = names.find((n) => n.bouncerName === 'fw')!;
    expect(fw.lastSeenAt).toBe(now);
    expect(fw.version).toBe('1.6.4');
    expect(fw.osName).toBe('Linux');
    expect(fw.osVersion).toBe('Debian 12');
    const bare = names.find((n) => n.bouncerName === 'bare')!;
    expect(bare.lastSeenAt).toBe(now - 60_000);
    expect(bare.version).toBeNull();
    expect(bare.osName).toBeNull();
    expect(bare.osVersion).toBeNull();
  });

  it('getBouncerNames takes the latest lastSeenAt across component kinds', async () => {
    const now = Date.now();
    await storage.saveBouncerMetrics([
      makeRow({ bouncerName: 'hy', componentKind: 'remediation', collectedAt: now - 3_600_000 }),
      makeRow({
        bouncerName: 'hy',
        componentKind: 'log_processor',
        collectedAt: now - 1000,
        version: null,
        osName: null,
        osVersion: null,
      }),
    ]);

    const [hy] = await storage.getBouncerNames();
    expect(hy.lastSeenAt).toBe(now - 1000);
    // Version/OS fall back to the other component that knows them.
    expect(hy.version).toBe('0.1.0');
    expect(hy.osName).toBe('linux');
  });

  it('getStats blockedRequests sums per-window dropped counters across the retention window', async () => {
    const now = Date.now();
    const day = 24 * 60 * 60 * 1000;

    await storage.saveBouncerMetrics([
      // (serverA, fwBouncer): 5 per-window snapshots — every value is summed.
      makeRow({
        lapiServerName: 'serverA',
        bouncerName: 'fwBouncer',
        componentKind: 'remediation',
        droppedItems: 100,
        collectedAt: now - 25 * day,
      }),
      makeRow({
        lapiServerName: 'serverA',
        bouncerName: 'fwBouncer',
        componentKind: 'remediation',
        droppedItems: 250,
        collectedAt: now - 20 * day,
      }),
      makeRow({
        lapiServerName: 'serverA',
        bouncerName: 'fwBouncer',
        componentKind: 'remediation',
        droppedItems: 80,
        collectedAt: now - 15 * day,
      }),
      makeRow({
        lapiServerName: 'serverA',
        bouncerName: 'fwBouncer',
        componentKind: 'remediation',
        droppedItems: 300,
        collectedAt: now - 10 * day,
      }),
      makeRow({
        lapiServerName: 'serverA',
        bouncerName: 'fwBouncer',
        componentKind: 'remediation',
        droppedItems: 300,
        collectedAt: now - 5 * day,
      }),

      // (serverA, nginxBouncer): 2 per-window snapshots.
      makeRow({
        lapiServerName: 'serverA',
        bouncerName: 'nginxBouncer',
        componentKind: 'remediation',
        droppedItems: 50,
        collectedAt: now - 12 * day,
      }),
      makeRow({
        lapiServerName: 'serverA',
        bouncerName: 'nginxBouncer',
        componentKind: 'remediation',
        droppedItems: 170,
        collectedAt: now - 1 * day,
      }),

      // log_processor row — must be excluded from the total.
      makeRow({
        lapiServerName: 'serverA',
        bouncerName: 'fwBouncer',
        componentKind: 'log_processor',
        droppedItems: 999,
        collectedAt: now - 5 * day,
      }),
    ]);

    const stats = await storage.getStats();
    // fwBouncer:    100 + 250 + 80 + 300 + 300 = 1030
    // nginxBouncer: 50 + 170                    = 220
    // log_processor excluded
    expect(stats.blockedRequests).toBe(1250);

    // Sanity: other fields still exist and are numeric
    expect(typeof stats.total).toBe('number');
    expect(typeof stats.filtered).toBe('number');
    expect(typeof stats.forwarded).toBe('number');
  });

  it('getStats blockedRequests counts a single snapshot directly (no baseline subtraction)', async () => {
    const now = Date.now();
    await storage.saveBouncerMetrics([
      makeRow({
        lapiServerName: 'serverB',
        bouncerName: 'singleBouncer',
        componentKind: 'remediation',
        droppedItems: 500,
        collectedAt: now - 1000,
      }),
    ]);

    const stats = await storage.getStats();
    // A single per-window row contributes its full value — no baseline pairing.
    expect(stats.blockedRequests).toBe(500);
  });

  it('saveBouncerMetrics ignores duplicates on (server, bouncer, kind, collectedAt)', async () => {
    // CrowdSec LAPI sometimes re-relays the SAME usage-metrics block (same
    // utc_now_timestamp, hence same collectedAt). The unique index +
    // onConflictDoNothing must keep us from double-counting per-window
    // counters in that case.
    const ts = Date.now() - 1000;
    await storage.saveBouncerMetrics([
      makeRow({
        lapiServerName: 'srvX',
        bouncerName: 'bX',
        componentKind: 'remediation',
        droppedItems: 100,
        collectedAt: ts,
      }),
    ]);
    // Same key, different value — must be silently dropped.
    await storage.saveBouncerMetrics([
      makeRow({
        lapiServerName: 'srvX',
        bouncerName: 'bX',
        componentKind: 'remediation',
        droppedItems: 999,
        collectedAt: ts,
      }),
    ]);
    // Different componentKind on same (server, bouncer, ts) is allowed.
    await storage.saveBouncerMetrics([
      makeRow({
        lapiServerName: 'srvX',
        bouncerName: 'bX',
        componentKind: 'log_processor',
        droppedItems: 7,
        collectedAt: ts,
      }),
    ]);

    const rows = await storage.getBouncerMetrics({});
    expect(rows).toHaveLength(2);
    const remediation = rows.find((r) => r.componentKind === 'remediation');
    // Original 100 wins — second insert was conflict-ignored.
    expect(remediation?.droppedItems).toBe(100);

    // And the homepage stat sees the canonical 100, not 100 + 999.
    const stats = await storage.getStats();
    expect(stats.blockedRequests).toBe(100);
  });

  it('never stores a lastSeenAt in the future, and recovers from a stored one', async () => {
    const year = 365 * 86_400_000;
    await storage.saveBouncerMetrics([makeRow({ collectedAt: Date.now() + year })]);
    const [fresh] = await storage.getBouncerNames();
    expect(fresh.lastSeenAt).toBeLessThanOrEqual(Date.now());

    // Row left by an older version.
    sqlite.prepare('UPDATE bouncers SET last_seen_at = ?').run(Date.now() + year);
    const reported = Date.now() - 1000;
    await storage.saveBouncerMetrics([makeRow({ collectedAt: reported })]);
    const [repaired] = await storage.getBouncerNames();
    expect(repaired.lastSeenAt).toBe(reported);
  });

  it('cleanupBouncerMetrics repairs a dead bouncer dated in the future', async () => {
    const reported = Date.now() - 86_400_000;
    const future = Date.now() + 365 * 86_400_000;
    await storage.saveBouncerMetrics([
      makeRow({ collectedAt: reported }),
      makeRow({ collectedAt: future }),
    ]);
    sqlite.prepare('UPDATE bouncers SET last_seen_at = ?').run(future);

    expect(await storage.cleanupBouncerMetrics(30)).toBe(1);

    const [bouncer] = await storage.getBouncerNames();
    expect(bouncer.lastSeenAt).toBe(reported);
  });

  it('cleanupBouncerMetrics deletes only old rows', async () => {
    const now = Date.now();
    const oldMs = now - 40 * 24 * 60 * 60 * 1000; // 40 days old
    const recentMs = now - 2 * 24 * 60 * 60 * 1000; // 2 days old

    await storage.saveBouncerMetrics([
      makeRow({ collectedAt: oldMs, bouncerName: 'old' }),
      makeRow({ collectedAt: recentMs, bouncerName: 'recent' }),
    ]);

    const deleted = await storage.cleanupBouncerMetrics(30);
    expect(deleted).toBe(1);

    const remaining = await storage.getBouncerMetrics({});
    expect(remaining).toHaveLength(1);
    expect(remaining[0].bouncerName).toBe('recent');
  });
});
