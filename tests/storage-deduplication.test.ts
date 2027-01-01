import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import * as schema from '../src/db/schema.js';
import Fastify from 'fastify';
import {
  createStorage,
  MAX_STORED_DECISIONS_PER_ALERT,
  type AlertStorage,
  type StoreAlertsResult,
} from '../src/storage/index.js';
import { createLogger } from '../src/logging.js';
import type { Alert } from '../src/models/alert.js';
import type { FilterEngineResult } from '../src/filters/types.js';

// Create in-memory database for testing
let sqlite: Database.Database;

function setupTestDatabase() {
  sqlite = new Database(':memory:');
  sqlite.pragma('journal_mode = WAL');
  sqlite.pragma('foreign_keys = ON');

  // Create tables (inline migration)
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      uuid TEXT,
      machine_id TEXT,
      scenario TEXT NOT NULL,
      scenario_hash TEXT,
      scenario_version TEXT,
      message TEXT,
      events_count INTEGER,
      capacity INTEGER,
      leakspeed TEXT,
      start_at TEXT,
      stop_at TEXT,
      created_at TEXT,
      received_at TEXT NOT NULL,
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

    CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_uuid ON alerts(uuid) WHERE uuid IS NOT NULL;

    CREATE TABLE IF NOT EXISTS decisions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
      uuid TEXT,
      origin TEXT,
      type TEXT NOT NULL,
      scope TEXT NOT NULL,
      value TEXT NOT NULL,
      duration TEXT,
      scenario TEXT,
      simulated INTEGER DEFAULT 0,
      until TEXT,
      created_at TEXT
    );
  `);
}

function createMockAlert(
  uuid?: string,
  decisionOrigin = 'crowdsec',
  withDecisions = true
): Alert {
  return {
    uuid,
    scenario: 'crowdsecurity/ssh-bf',
    scenario_hash: 'abc123',
    scenario_version: '1.0.0',
    message: 'SSH bruteforce attack',
    events_count: 10,
    start_at: '2024-01-01T00:00:00Z',
    stop_at: '2024-01-01T00:01:00Z',
    capacity: 10,
    leakspeed: '10s',
    simulated: false,
    events: [],
    source: {
      scope: 'ip',
      value: '192.168.1.100',
    },
    decisions: withDecisions
      ? [
          {
            origin: decisionOrigin,
            type: 'ban',
            scope: 'ip',
            value: '192.168.1.100',
            duration: '4h',
            scenario: 'crowdsecurity/ssh-bf',
          },
        ]
      : undefined,
  };
}

function createMockFilterDetails(
  count: number
): FilterEngineResult['filterDetails'] {
  return Array.from({ length: count }, (_, i) => ({
    alertIndex: i,
    filtered: false,
    matchedFilters: [],
  }));
}

/** Row ids of the alerts of a batch that have replicable decisions. */
function replicableIds(result: StoreAlertsResult): number[] {
  return result.stored.filter((x) => result.replicableIndices.includes(x.index)).map((x) => x.id);
}

// Mock getDatabaseContext to use our test database
vi.mock('../src/db/index.js', () => ({
  getDatabaseContext: () => {
    const db = drizzle(sqlite, { schema });
    return { db, schema, isPostgres: false };
  },
}));

describe('Storage Deduplication', () => {
  let storage: AlertStorage;

  beforeEach(() => {
    setupTestDatabase();
    storage = createStorage();
  });

  afterEach(() => {
    sqlite.close();
  });

  describe('isReplicatedAlert - Skip alerts with crowdsieve-replication origin', () => {
    it('should store alerts without decisions', async () => {
      const alerts = [createMockAlert('uuid-1', 'crowdsec', false)];
      const filterDetails = createMockFilterDetails(1);

      await storage.storeAlerts(alerts, filterDetails);

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(1);
    });

    it('should list the decisions of one alert only', async () => {
      await storage.storeAlerts(
        [createMockAlert('uuid-a'), createMockAlert('uuid-b', 'capi'), createMockAlert('uuid-c', 'x', false)],
        createMockFilterDetails(3)
      );
      const rows = sqlite.prepare('SELECT id FROM alerts ORDER BY id').all() as { id: number }[];

      const a = await storage.getAlertDecisions(rows[0].id);
      expect(a).toHaveLength(1);
      expect(a[0]).toMatchObject({ origin: 'crowdsec', type: 'ban', value: '192.168.1.100', duration: '4h' });

      const b = await storage.getAlertDecisions(rows[1].id);
      expect(b).toHaveLength(1);
      expect(b[0].origin).toBe('capi');

      expect(await storage.getAlertDecisions(rows[2].id)).toEqual([]);
      expect(await storage.getAlertDecisions(99999)).toEqual([]);
    });

    it('should store alerts with non-replication origin decisions', async () => {
      const alerts = [
        createMockAlert('uuid-1', 'crowdsec'),
        createMockAlert('uuid-2', 'capi'),
        createMockAlert('uuid-3', 'local'),
      ];
      const filterDetails = createMockFilterDetails(3);

      await storage.storeAlerts(alerts, filterDetails);

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(3);
    });

    it('should SKIP alerts with crowdsieve-replication origin decisions', async () => {
      const alerts = [
        createMockAlert('uuid-1', 'crowdsieve-replication'),
        createMockAlert('uuid-2', 'crowdsec'), // This one should be stored
      ];
      const filterDetails = createMockFilterDetails(2);

      await storage.storeAlerts(alerts, filterDetails);

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(1);

      const stored = sqlite.prepare('SELECT uuid FROM alerts').get() as { uuid: string };
      expect(stored.uuid).toBe('uuid-2');
    });

    it('should handle case-insensitive replication origin', async () => {
      const alertsUpperCase = [createMockAlert('uuid-upper', 'CROWDSIEVE-REPLICATION')];
      const alertsMixedCase = [createMockAlert('uuid-mixed', 'CrowdSieve-Replication')];

      await storage.storeAlerts(alertsUpperCase, createMockFilterDetails(1));
      await storage.storeAlerts(alertsMixedCase, createMockFilterDetails(1));

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(0); // Both should be skipped
    });

    it('should SKIP if ANY decision has crowdsieve-replication origin', async () => {
      // Alert with mixed origins - one crowdsieve-replication, one capi
      const mixedAlert: Alert = {
        ...createMockAlert('uuid-mixed'),
        decisions: [
          {
            origin: 'capi',
            type: 'ban',
            scope: 'ip',
            value: '192.168.1.100',
            duration: '4h',
          },
          {
            origin: 'crowdsieve-replication',
            type: 'ban',
            scope: 'ip',
            value: '192.168.1.101',
            duration: '4h',
          },
        ],
      };

      await storage.storeAlerts([mixedAlert], createMockFilterDetails(1));

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(0); // Should be skipped
    });
  });

  describe('UUID deduplication', () => {
    it('should store alert with null UUID', async () => {
      const alerts = [createMockAlert(undefined, 'crowdsec')];
      const filterDetails = createMockFilterDetails(1);

      await storage.storeAlerts(alerts, filterDetails);

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(1);
    });

    it('should skip alert with duplicate UUID (same batch)', async () => {
      const alerts = [
        createMockAlert('same-uuid', 'crowdsec'),
        createMockAlert('same-uuid', 'crowdsec'), // Duplicate
      ];
      const filterDetails = createMockFilterDetails(2);

      await storage.storeAlerts(alerts, filterDetails);

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(1);
    });

    it('should skip alert with duplicate UUID (different batch)', async () => {
      const alerts1 = [createMockAlert('unique-uuid', 'crowdsec')];
      const alerts2 = [createMockAlert('unique-uuid', 'crowdsec')]; // Same UUID

      await storage.storeAlerts(alerts1, createMockFilterDetails(1));
      await storage.storeAlerts(alerts2, createMockFilterDetails(1));

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(1);
    });

    it('should store alerts with different UUIDs', async () => {
      const alerts = [
        createMockAlert('uuid-1', 'crowdsec'),
        createMockAlert('uuid-2', 'crowdsec'),
        createMockAlert('uuid-3', 'crowdsec'),
      ];
      const filterDetails = createMockFilterDetails(3);

      await storage.storeAlerts(alerts, filterDetails);

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(3);
    });

    it('should allow multiple alerts with null UUID', async () => {
      const alerts = [
        createMockAlert(undefined, 'crowdsec'),
        createMockAlert(undefined, 'crowdsec'),
        createMockAlert(undefined, 'crowdsec'),
      ];
      const filterDetails = createMockFilterDetails(3);

      await storage.storeAlerts(alerts, filterDetails);

      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(3);
    });
  });

  describe('replicableIndices tracking', () => {
    it('should return empty replicableIndices for alerts without replicable decisions', async () => {
      const alerts = [createMockAlert('uuid-1', 'crowdseve', false)];
      const filterDetails = createMockFilterDetails(1);

      const result = await storage.storeAlerts(alerts, filterDetails);

      expect(result.replicableIndices).toEqual([]);
    });

    it('should return replicableIndices for alerts with non-crowdsieve decisions', async () => {
      const alerts = [
        createMockAlert('uuid-1', 'capi'), // Index 0 - replicable
        createMockAlert('uuid-2', 'local'), // Index 1 - replicable
      ];
      const filterDetails = createMockFilterDetails(2);

      const result = await storage.storeAlerts(alerts, filterDetails);

      expect(result.replicableIndices).toEqual([0, 1]);
    });

    it('should exclude crowdsieve origin from replicableIndices', async () => {
      const alerts = [
        createMockAlert('uuid-1', 'capi'), // Index 0 - replicable
        createMockAlert('uuid-2', 'crowdsieve'), // Index 1 - NOT replicable (crowdsieve origin)
        createMockAlert('uuid-3', 'local'), // Index 2 - replicable
      ];
      const filterDetails = createMockFilterDetails(3);

      const result = await storage.storeAlerts(alerts, filterDetails);

      expect(result.replicableIndices).toEqual([0, 2]);
    });
  });

  describe('markAlertsReplicated', () => {
    it('should mark alerts as replicated', async () => {
      const alerts = [
        createMockAlert('uuid-1', 'capi'),
        createMockAlert('uuid-2', 'capi'),
      ];
      const filterDetails = createMockFilterDetails(2);

      const result = await storage.storeAlerts(alerts, filterDetails);

      // Initially not replicated
      let rows = sqlite.prepare('SELECT replicated FROM alerts').all() as { replicated: number }[];
      expect(rows.every((r) => r.replicated === 0)).toBe(true);

      // Mark as replicated
      await storage.markAlertsReplicated(replicableIds(result));

      // Now replicated
      rows = sqlite.prepare('SELECT replicated FROM alerts').all() as { replicated: number }[];
      expect(rows.every((r) => r.replicated === 1)).toBe(true);
    });

    it('should only mark the given rows as replicated', async () => {
      const alerts = [
        createMockAlert('uuid-1', 'capi'),
        createMockAlert('uuid-2', 'capi'),
        createMockAlert('uuid-3', 'capi'),
      ];
      const filterDetails = createMockFilterDetails(3);

      const result = await storage.storeAlerts(alerts, filterDetails);

      // Only mark the row of index 1 as replicated
      await storage.markAlertsReplicated([result.stored[1].id]);

      const rows = sqlite.prepare('SELECT uuid, replicated FROM alerts ORDER BY uuid').all() as { uuid: string; replicated: number }[];
      expect(rows[0].replicated).toBe(0); // uuid-1
      expect(rows[1].replicated).toBe(1); // uuid-2
      expect(rows[2].replicated).toBe(0); // uuid-3
    });
  });

  describe('Index mapping after skipping', () => {
    it('should correctly map indices when alerts are skipped', async () => {
      const alerts = [
        createMockAlert('uuid-1', 'capi'), // Index 0 - stored
        createMockAlert('uuid-1', 'capi'), // Index 1 - skipped (duplicate)
        createMockAlert('uuid-2', 'capi'), // Index 2 - stored
      ];
      const filterDetails = createMockFilterDetails(3);

      const result = await storage.storeAlerts(alerts, filterDetails);

      // Should have stored 2 alerts
      const count = sqlite.prepare('SELECT COUNT(*) as count FROM alerts').get() as { count: number };
      expect(count.count).toBe(2);

      // replicableIndices should have indices 0 and 2 (index 1 was skipped)
      expect(result.replicableIndices).toEqual([0, 2]);

      // Mark as replicated
      await storage.markAlertsReplicated(replicableIds(result));

      // Both stored alerts should be replicated
      const replicated = sqlite.prepare('SELECT COUNT(*) as count FROM alerts WHERE replicated = 1').get() as { count: number };
      expect(replicated.count).toBe(2);
    });

    it('should report the row id of each stored index after skipping', async () => {
      const alerts = [
        createMockAlert('uuid-1', 'capi'), // Index 0 - stored
        createMockAlert('uuid-1', 'capi'), // Index 1 - skipped (duplicate)
        createMockAlert('uuid-2', 'capi'), // Index 2 - stored
      ];
      const filterDetails = createMockFilterDetails(3);

      const result = await storage.storeAlerts(alerts, filterDetails);
      expect(result.stored.map((x) => x.index)).toEqual([0, 2]);

      // Mark the row of index 2 as forwarded (should update uuid-2)
      await storage.markAlertsForwarded([result.stored.find((x) => x.index === 2)!.id]);

      const forwarded = sqlite.prepare('SELECT uuid FROM alerts WHERE forwarded_to_capi = 1').all() as { uuid: string }[];
      expect(forwarded).toHaveLength(1);
      expect(forwarded[0].uuid).toBe('uuid-2');
    });
  });

  describe('Overlapping batches (issue #144)', () => {
    it('marks the rows of the batch that asks, not those of a batch stored since', async () => {
      // Request A stores [a0]; request B stores [b0, b1] before A gets CAPI's answer.
      const a = await storage.storeAlerts([createMockAlert('a0', 'capi')], createMockFilterDetails(1));
      const b = await storage.storeAlerts(
        [createMockAlert('b0', 'capi'), createMockAlert('b1', 'capi')],
        createMockFilterDetails(2)
      );

      // A then marks its only alert, B its second one.
      await storage.markAlertsForwarded(a.stored.map((x) => x.id));
      await storage.markAlertsForwarded([b.stored[1].id]);
      await storage.markAlertsReplicated(a.stored.map((x) => x.id));

      const rows = sqlite
        .prepare('SELECT uuid, forwarded_to_capi, replicated FROM alerts ORDER BY uuid')
        .all() as { uuid: string; forwarded_to_capi: number; replicated: number }[];
      expect(rows).toEqual([
        { uuid: 'a0', forwarded_to_capi: 1, replicated: 1 },
        { uuid: 'b0', forwarded_to_capi: 0, replicated: 0 },
        { uuid: 'b1', forwarded_to_capi: 1, replicated: 0 },
      ]);
    });
  });

  describe('scenario sanitising', () => {
    function storedScenarios(uuid: string) {
      const alert = sqlite.prepare('SELECT id, scenario, raw_json FROM alerts WHERE uuid = ?').get(uuid) as {
        id: number;
        scenario: string;
        raw_json: string;
      };
      const decision = sqlite
        .prepare('SELECT scenario FROM decisions WHERE alert_id = ?')
        .get(alert.id) as { scenario: string };
      return { alert, decision };
    }

    it.each([
      'crowdsecurity/ssh-bf',
      'crowdsecurity/vpatch-CVE-2023-49103',
      'crowdsecurity/appsec-vpatch',
      'ltsich/http-w00tw00t',
      "manual 'ban' from 'localhost'",
      'manual ban: "spam" from 10.0.0.1 (ticket #42)',
    ])('keeps a legitimate scenario unchanged: %s', async (scenario) => {
      const alert = createMockAlert('legit');
      alert.scenario = scenario;
      alert.decisions![0].scenario = scenario;

      await storage.storeAlerts([alert], createMockFilterDetails(1));

      const { alert: row, decision } = storedScenarios('legit');
      expect(row.scenario).toBe(scenario);
      expect(decision.scenario).toBe(scenario);
    });

    it('strips markup and control characters and caps the length', async () => {
      const alert = createMockAlert('xss');
      alert.scenario = '<img src=x onerror=alert(1)>\u0000\n' + 'a'.repeat(400);
      alert.decisions![0].scenario = 'crowdsecurity/<script>x</script>';

      const result = await storage.storeAlerts([alert], createMockFilterDetails(1));

      const { alert: row, decision } = storedScenarios('xss');
      expect(row.scenario).not.toMatch(/[<>\u0000-\u001f]/);
      expect(row.scenario.startsWith('img src=x onerror=alert(1)a')).toBe(true);
      expect(row.scenario).toHaveLength(256);
      expect(decision.scenario).toBe('crowdsecurity/scriptx/script');
      // The raw payload is kept as received, and the alert stays replicable.
      expect(JSON.parse(row.raw_json).scenario).toBe(alert.scenario);
      expect(result.replicableIndices).toEqual([0]);
    });
  });
});

describe('Untrusted alert content', () => {
  let storage: AlertStorage;

  beforeEach(() => {
    setupTestDatabase();
    storage = createStorage();
  });

  afterEach(() => {
    sqlite.close();
  });

  /** Status of GET /api/alerts and of the detail of the latest alert. */
  async function alertRoutes() {
    process.env.DASHBOARD_API_KEY = 'test-key-untrusted-alerts';
    const app = Fastify();
    app.decorate('config', { lapi_servers: [], proxy: {} } as never);
    app.decorate('storage', storage);
    app.decorate('proxyLogger', createLogger({ level: 'silent' }));
    await app.register(import('../src/proxy/routes/api.js'));
    const headers = { 'x-api-key': 'test-key-untrusted-alerts' };
    const list = await app.inject({ url: '/api/alerts', headers });
    const detail = await app.inject({ url: '/api/alerts/1', headers });
    await app.close();
    return { list, detail };
  }

  it('answers 401 to a non-ASCII API key of the expected length', async () => {
    process.env.DASHBOARD_API_KEY = 'abcd';
    const app = Fastify();
    app.decorate('config', { lapi_servers: [], proxy: {} } as never);
    app.decorate('storage', storage);
    app.decorate('proxyLogger', createLogger({ level: 'silent' }));
    await app.register(import('../src/proxy/routes/api.js'));
    const res = await app.inject({ url: '/api/alerts', headers: { 'x-api-key': 'abc\u00e9' } });
    await app.close();
    expect(res.statusCode).toBe(401);
  });

  it('keeps GET /api/alerts working after badly typed fields', async () => {
    const alerts = [
      {
        scenario: 'x',
        events_count: 'x',
        capacity: 1.5,
        message: { a: 1 },
        simulated: 'yes',
        machine_id: ['m'],
        source: { scope: 'ip', value: '203.0.113.9', latitude: 'x', longitude: {}, cn: 5 },
      },
      { scenario: { nested: true }, source: 'none', decisions: 'none' },
      createMockAlert('valid'),
    ] as unknown as Alert[];

    const result = await storage.storeAlerts(alerts, createMockFilterDetails(3));

    expect(result.stored).toHaveLength(3);
    const { list, detail } = await alertRoutes();
    expect(list.statusCode).toBe(200);
    expect(list.json()).toHaveLength(3);
    expect(detail.statusCode).toBe(200);
    expect(detail.json()).toMatchObject({
      sourceValue: '203.0.113.9',
      eventsCount: null,
      capacity: null,
      geoLatitude: null,
    });
  });

  it('keeps GET /api/alerts working with values stored by an older version', async () => {
    await storage.storeAlerts([createMockAlert('old')], createMockFilterDetails(1));
    sqlite.exec("UPDATE alerts SET events_count = 'x', capacity = 1.5, geo_latitude = 'x'");

    const { list, detail } = await alertRoutes();
    expect(list.statusCode).toBe(200);
    expect(detail.statusCode).toBe(200);
  });

  it('stores the valid decisions next to malformed ones, up to a limit', async () => {
    const alert = createMockAlert('many');
    const decision = alert.decisions![0];
    alert.decisions = [
      null,
      {},
      { ...decision, origin: 5 },
      ...Array(MAX_STORED_DECISIONS_PER_ALERT + 500).fill(decision),
    ] as unknown as Alert['decisions'];
    const warn = vi.fn();

    const result = await storage.storeAlerts([alert], createMockFilterDetails(1), {
      logger: { warn },
    });

    // {} takes one of the slots, then is left out (NOT NULL columns).
    const stored = await storage.getAlertDecisions(result.stored[0].id);
    expect(stored).toHaveLength(MAX_STORED_DECISIONS_PER_ALERT - 1);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(result.replicableIndices).toEqual([0]);
  });

  it('stores the other alerts when one fails, and reports them in batch order', async () => {
    sqlite.exec(`CREATE TRIGGER bad BEFORE INSERT ON decisions WHEN NEW.value = 'bad'
      BEGIN SELECT RAISE(ABORT, 'refused'); END`);
    const alerts = ['c', 'bad', 'a', 'b'].map((uuid) => createMockAlert(uuid));
    alerts[1].decisions![0].value = 'bad';
    const warn = vi.fn();

    const result = await storage.storeAlerts(alerts, createMockFilterDetails(4), {
      logger: { warn },
    });

    expect(result.stored.map((x) => x.index)).toEqual([0, 2, 3]);
    const uuidOf = sqlite.prepare('SELECT uuid FROM alerts WHERE id = ?').pluck();
    expect(result.stored.map((x) => uuidOf.get(x.id))).toEqual(['c', 'a', 'b']);
    expect(sqlite.prepare('SELECT COUNT(*) FROM alerts').pluck().get()).toBe(3);
    expect(sqlite.prepare('SELECT COUNT(*) FROM decisions').pluck().get()).toBe(3);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith(expect.objectContaining({ index: 1 }), expect.any(String));
  });

  it('does not retry one by one when the database itself fails', async () => {
    const transaction = vi.spyOn(sqlite, 'transaction').mockImplementation(() => {
      throw Object.assign(new Error('disk full'), { code: 'SQLITE_FULL' });
    });
    await expect(
      storage.storeAlerts(
        [createMockAlert('x'), createMockAlert('y')],
        createMockFilterDetails(2)
      )
    ).rejects.toThrow();
    expect(transaction).toHaveBeenCalledTimes(1);
  });

  it('writes a batch in a single transaction', async () => {
    const exec: string[] = [];
    const original = sqlite.prepare.bind(sqlite);
    vi.spyOn(sqlite, 'prepare').mockImplementation(((source: string) => {
      const statement = original(source);
      if (/^insert/i.test(source)) exec.push(sqlite.inTransaction ? 'in' : 'out');
      return statement;
    }) as never);
    const transaction = vi.spyOn(sqlite, 'transaction');
    const alerts = Array.from({ length: 50 }, (_, i) => createMockAlert(`t-${i}`));

    await storage.storeAlerts(alerts, createMockFilterDetails(50));

    expect(transaction).toHaveBeenCalledTimes(1);
    // 50 alerts, and their decisions in one statement.
    expect(exec).toEqual(Array(51).fill('in'));
  });
});
