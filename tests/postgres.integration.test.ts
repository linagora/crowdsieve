/**
 * PostgreSQL Integration Tests
 *
 * These tests run against a real PostgreSQL database.
 * They are designed to run in CI with a PostgreSQL service container.
 *
 * Required environment variables:
 *   STORAGE_TYPE=postgres
 *   POSTGRES_HOST, POSTGRES_PORT, POSTGRES_DATABASE, POSTGRES_USER, POSTGRES_PASSWORD
 */

import { randomBytes } from 'node:crypto';
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { initializeDatabase, closeDatabase, getDatabaseContext } from '../src/db/index.js';
import { createStorage } from '../src/storage/index.js';
import { initializePostgres, closePostgres } from '../src/db/postgres.js';
import type { Alert } from '../src/models/alert.js';
import type { Config } from '../src/config/index.js';
import { eq } from 'drizzle-orm';
import pino from 'pino';

// Skip tests if not configured for PostgreSQL
const isPostgresConfigured =
  process.env.STORAGE_TYPE === 'postgres' &&
  process.env.POSTGRES_DATABASE &&
  process.env.POSTGRES_USER;

const describePostgres = isPostgresConfigured ? describe : describe.skip;

// Create a silent logger for tests
const logger = pino({ level: 'silent' });

// Create test config from environment
function createTestConfig(): Config {
  return {
    proxy: {
      listen_port: 8080,
      capi_url: 'https://api.crowdsec.net',
      auth: { type: 'none' },
    },
    storage: {
      type: 'postgres',
      path: './data/test.db',
      retention_days: 30,
      postgres: {
        host: process.env.POSTGRES_HOST || 'localhost',
        port: parseInt(process.env.POSTGRES_PORT || '5432', 10),
        database: process.env.POSTGRES_DATABASE || 'crowdsieve_test',
        user: process.env.POSTGRES_USER || 'crowdsieve',
        password: process.env.POSTGRES_PASSWORD || '',
        ssl: process.env.POSTGRES_SSL === 'true',
        ssl_reject_unauthorized: process.env.POSTGRES_SSL_REJECT_UNAUTHORIZED !== 'false',
        pool_size: 5,
      },
    },
    lapi_servers: [],
    filters: [],
    filter_errors: [],
    geoip: { enabled: false },
    ipinfo: { enabled: false },
    dashboard: { enabled: false },
    cleanup: { enabled: false, interval_hours: 24 },
  };
}

// Create a test alert
function createTestAlert(overrides: Partial<Alert> = {}): Alert {
  const now = new Date().toISOString();
  return {
    uuid: `test-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    machine_id: 'test-machine',
    scenario: 'crowdsecurity/test-scenario',
    scenario_hash: 'abc123',
    scenario_version: '1.0.0',
    message: 'Test alert message',
    events_count: 5,
    capacity: 0,
    leakspeed: '1m',
    start_at: now,
    stop_at: now,
    created_at: now,
    simulated: false,
    remediation: true,
    source: {
      scope: 'ip',
      value: '192.168.1.100',
      ip: '192.168.1.100',
      cn: 'US',
    },
    decisions: [
      {
        uuid: `decision-${Date.now()}`,
        origin: 'crowdsec',
        type: 'ban',
        scope: 'ip',
        value: '192.168.1.100',
        duration: '4h',
        scenario: 'crowdsecurity/test-scenario',
        simulated: false,
      },
    ],
    ...overrides,
  };
}

describePostgres('PostgreSQL Integration', () => {
  beforeAll(async () => {
    const config = createTestConfig();
    await initializeDatabase(config, logger);
  });

  afterAll(async () => {
    await closeDatabase();
  });

  describe('Database Connection', () => {
    it('should connect to PostgreSQL successfully', () => {
      const { isPostgres } = getDatabaseContext();
      expect(isPostgres).toBe(true);
    });

    it('should have initialized tables', async () => {
      const { db, schema } = getDatabaseContext();
      // Query alerts table to verify it exists
      const result = await db.select().from(schema.alerts).limit(1);
      expect(Array.isArray(result)).toBe(true);
    });
  });

  describe('Storage Operations', () => {
    const storage = createStorage();

    it('should store alerts with decisions', async () => {
      const alert = createTestAlert({
        source: { scope: 'ip', value: '10.0.0.1', ip: '10.0.0.1', cn: 'FR' },
      });

      await storage.storeAlerts([alert], [{ filtered: false, matchedFilters: [] }], undefined);

      const results = await storage.queryAlerts({ sourceIp: '10.0.0.1' });
      expect(results.length).toBeGreaterThanOrEqual(1);
      expect(results[0].sourceIp).toBe('10.0.0.1');
      expect(results[0].scenario).toBe('crowdsecurity/test-scenario');
    });

    it('should query alerts with filters', async () => {
      // Store alerts with different countries
      const alertFR = createTestAlert({
        uuid: `test-fr-${Date.now()}`,
        source: { scope: 'ip', value: '10.0.0.2', ip: '10.0.0.2', cn: 'FR' },
      });
      const alertDE = createTestAlert({
        uuid: `test-de-${Date.now()}`,
        source: { scope: 'ip', value: '10.0.0.3', ip: '10.0.0.3', cn: 'DE' },
      });

      await storage.storeAlerts(
        [alertFR, alertDE],
        [
          { filtered: false, matchedFilters: [] },
          { filtered: true, matchedFilters: [{ name: 'test', reason: 'test filter' }] },
        ],
        undefined
      );

      // Query filtered alerts
      const filteredResults = await storage.queryAlerts({ filtered: true });
      expect(filteredResults.some((a) => a.geoCountryCode === 'DE')).toBe(true);

      // Query by country
      const frResults = await storage.queryAlerts({ sourceCountry: 'FR' });
      expect(frResults.length).toBeGreaterThanOrEqual(1);
    });

    it('should query alerts by machine ID', async () => {
      const machineId = `machine-${Date.now()}`;
      const alert = createTestAlert({
        machine_id: machineId,
        source: { scope: 'ip', value: '10.0.0.4', ip: '10.0.0.4', cn: 'US' },
      });

      await storage.storeAlerts([alert], [{ filtered: false, matchedFilters: [] }], undefined);

      const results = await storage.queryAlerts({ machineId });
      expect(results.length).toBeGreaterThanOrEqual(1);
      expect(results[0].machineId).toBe(machineId);
    });

    it('should upsert bouncer metrics across snapshots (GREATEST, not MAX)', async () => {
      // Regression: the bouncers upsert previously used MAX(a, b), which is
      // SQLite's scalar max but an aggregate in PostgreSQL, so the second
      // (conflicting) snapshot threw a DrizzleQueryError and metrics were lost.
      const bouncerName = `regression-bouncer-${Date.now()}`;
      const baseRow = {
        lapiServerName: 'regression-lapi',
        componentKind: 'remediation',
        bouncerName,
        bouncerType: 'crowdsec-bouncer',
        osName: 'linux',
        osVersion: '1.0',
        version: '1.0.0',
        activeDecisions: 1,
        processedItems: 10,
        droppedItems: 2,
        bytesProcessed: 100,
        collectedAt: Date.now(),
        metricsJson: '[]',
      };

      // First snapshot creates the registry row + a metric.
      await storage.saveBouncerMetrics([baseRow]);
      // Second snapshot (newer collectedAt, same bouncer) hits onConflictDoUpdate
      // on the registry -> exercises GREATEST(last_seen_at, ...). Must not throw.
      await expect(
        storage.saveBouncerMetrics([{ ...baseRow, collectedAt: baseRow.collectedAt + 60_000 }])
      ).resolves.not.toThrow();

      const rows = (await storage.getBouncerMetrics({})).filter(
        (r) => r.bouncerName === bouncerName
      );
      // Both snapshots persisted (distinct collectedAt -> not deduped).
      expect(rows).toHaveLength(2);
    });

    it('should store badly typed alerts and many decisions in one batch', async () => {
      const decision = createTestAlert().decisions![0];
      const uuid = `typed-${Date.now()}`;
      const result = await storage.storeAlerts(
        [
          {
            uuid,
            scenario: 'typed\u0000',
            message: 'nul\u0000',
            events_count: 'x',
            capacity: 1e12,
            simulated: 'yes',
            source: { scope: 'ip', value: '203.0.113.9', latitude: 'x' },
            decisions: [null, {}, ...Array(1200).fill(decision)],
          } as unknown as Alert,
          createTestAlert({ uuid }), // duplicate in the batch
          createTestAlert(),
        ],
        Array.from({ length: 3 }, (_, i) => ({
          alertIndex: i,
          filtered: false,
          matchedFilters: [],
        }))
      );

      expect(result.stored.map((x) => x.index)).toEqual([0, 2]);
      expect(await storage.getAlertDecisions(result.stored[0].id)).toHaveLength(999);
      await storage.markAlertsForwarded(result.stored.map((x) => x.id));
      const row = await storage.getAlertById(result.stored[0].id);
      expect(row).toMatchObject({ eventsCount: null, capacity: null, forwardedToCapi: true });
    });

    it('should not deadlock on batches holding the same alerts in another order', async () => {
      for (let round = 0; round < 5; round++) {
        const batch = Array.from({ length: 100 }, (_, i) =>
          createTestAlert({ uuid: `order-${Date.now()}-${round}-${i}` })
        );
        const details = batch.map((_, i) => ({
          alertIndex: i,
          filtered: false,
          matchedFilters: [],
        }));
        const warn = vi.fn();
        const results = await Promise.all(
          [batch, [...batch].reverse()].map((alerts) =>
            storage.storeAlerts(alerts, details, { logger: { warn } })
          )
        );
        expect(results.reduce((n, r) => n + r.stored.length, 0)).toBe(100);
        expect(warn).not.toHaveBeenCalled();
      }
    });

    it('should store the other alerts when one is refused', async () => {
      // Too long for the index on machine_id, even compressed.
      const machine_id = randomBytes(9000).toString('base64');
      const alerts = [createTestAlert(), createTestAlert({ machine_id }), createTestAlert()];
      const warn = vi.fn();
      const result = await storage.storeAlerts(
        alerts,
        alerts.map((_, i) => ({ alertIndex: i, filtered: false, matchedFilters: [] })),
        { logger: { warn } }
      );

      expect(result.stored.map((x) => x.index)).toEqual([0, 2]);
      for (const { id, index } of result.stored) {
        expect((await storage.getAlertById(id))?.uuid).toBe(alerts[index].uuid);
        expect(await storage.getAlertDecisions(id)).toHaveLength(1);
      }
      expect(warn).toHaveBeenCalledTimes(1);
    });

    it('should bound bouncer timestamps and counters', async () => {
      const bouncerName = `future-${Date.now()}`;
      const row = {
        lapiServerName: 'srv1',
        bouncerName,
        componentKind: 'remediation',
        bytesProcessed: 5_000_000_000,
        metricsJson: '[]',
      };
      const reported = Date.now() - 60_000;
      const lastSeen = async () =>
        (await storage.getBouncerNames()).find((b) => b.bouncerName === bouncerName)?.lastSeenAt;
      const poison = async () => {
        const { db, schema } = getDatabaseContext();
        await db
          .update(schema.bouncers)
          .set({ lastSeenAt: Date.now() + 1e10 })
          .where(eq(schema.bouncers.bouncerName, bouncerName));
      };

      await storage.saveBouncerMetrics([{ ...row, collectedAt: reported }]);
      await poison();
      await storage.cleanupBouncerMetrics(30);
      expect(await lastSeen()).toBe(reported);

      await poison();
      await storage.saveBouncerMetrics([{ ...row, collectedAt: reported + 1000 }]);
      expect(await lastSeen()).toBe(reported + 1000);
    });

    it('should aggregate blockedRequests from remediation metrics (node-postgres QueryResult)', async () => {
      // Regression: getStats() read db.execute()'s result as a bare array, but
      // drizzle-orm/node-postgres resolves it to a pg QueryResult ({ rows }),
      // so [0]?.total was undefined and blockedRequests was pinned to 0 on PG
      // regardless of the data. Note metricsJson must be non-empty: the query
      // skips rows with metrics_json = '[]'.
      const baseline = (await storage.getStats()).blockedRequests;

      const dropped = 1234;
      await storage.saveBouncerMetrics([
        {
          lapiServerName: 'blocked-req-lapi',
          componentKind: 'remediation',
          bouncerName: `blocked-req-bouncer-${Date.now()}`,
          bouncerType: 'crowdsec-bouncer',
          osName: 'linux',
          osVersion: '1.0',
          version: '1.0.0',
          activeDecisions: 0,
          processedItems: 9999,
          droppedItems: dropped,
          bytesProcessed: 0,
          collectedAt: Date.now(),
          metricsJson: '[{"name":"dropped","unit":"request","value":1234}]',
        },
      ]);

      const after = (await storage.getStats()).blockedRequests;
      expect(after).toBeGreaterThan(0);
      expect(after).toBe(baseline + dropped);
    });

    it('should get statistics', async () => {
      const stats = await storage.getStats();

      expect(stats).toHaveProperty('total');
      expect(stats).toHaveProperty('filtered');
      expect(stats).toHaveProperty('forwarded');
      expect(stats).toHaveProperty('topScenarios');
      expect(stats).toHaveProperty('topCountries');
      expect(stats).toHaveProperty('timeBounds');

      expect(typeof stats.total).toBe('number');
      expect(stats.total).toBeGreaterThanOrEqual(1);
      expect(Array.isArray(stats.topScenarios)).toBe(true);
      expect(Array.isArray(stats.topCountries)).toBe(true);
    });

    it('should get alert by ID', async () => {
      const alert = createTestAlert({
        uuid: `test-getbyid-${Date.now()}`,
        source: { scope: 'ip', value: '10.0.0.5', ip: '10.0.0.5', cn: 'UK' },
      });

      await storage.storeAlerts([alert], [{ filtered: false, matchedFilters: [] }], undefined);

      // Get the most recent alert
      const results = await storage.queryAlerts({ sourceIp: '10.0.0.5', limit: 1 });
      expect(results.length).toBe(1);

      const retrieved = await storage.getAlertById(results[0].id);
      expect(retrieved).not.toBeNull();
      expect(retrieved?.uuid).toBe(alert.uuid);

      // The alert's own decisions are readable by alert id
      const decisions = await storage.getAlertDecisions(results[0].id);
      expect(decisions.length).toBe(alert.decisions?.length ?? 0);
      expect(decisions[0]?.type).toBe(alert.decisions?.[0]?.type);
    });

    it('should cleanup old alerts', async () => {
      // Store an old alert (simulate by using cleanup with 0 days retention)
      const alert = createTestAlert({
        uuid: `test-cleanup-${Date.now()}`,
        source: { scope: 'ip', value: '10.0.0.99', ip: '10.0.0.99', cn: 'XX' },
      });

      await storage.storeAlerts([alert], [{ filtered: false, matchedFilters: [] }], undefined);

      // Cleanup with 0 days should delete everything
      const deleted = await storage.cleanup(0);
      expect(typeof deleted).toBe('number');
      expect(deleted).toBeGreaterThanOrEqual(1);
    });
  });

  describe('Alert search by range and country', () => {
    const storage = createStorage();
    const suffix = Date.now();

    beforeAll(async () => {
      const sources = [
        { scope: 'ip', value: '172.31.16.1', ip: '172.31.16.1', cn: 'FR' },
        { scope: 'ip', value: '172.31.17.2', ip: '172.31.17.2', cn: 'FR' },
        { scope: 'ip', value: '172.31.200.3', ip: '172.31.200.3', cn: 'DE' },
        { scope: 'range', value: '172.31.18.0/24', range: '172.31.18.0/24', cn: 'FR' },
        { scope: 'ip', value: '2001:db8:42::1', ip: '2001:db8:42::1', cn: 'DE' },
      ];
      for (const [i, source] of sources.entries()) {
        await storage.storeAlerts(
          [createTestAlert({ uuid: `test-range-${suffix}-${i}`, source })],
          [{ filtered: false, matchedFilters: [] }],
          undefined
        );
      }
    });

    it('lists the alerts whose source address or range lies inside a CIDR', async () => {
      const results = await storage.queryAlerts({ sourceIp: '172.31.16.0/20' });
      expect(results.map((a) => a.sourceValue).sort()).toEqual([
        '172.31.16.1',
        '172.31.17.2',
        '172.31.18.0/24',
      ]);
    });

    it('applies limit and offset to the matching alerts', async () => {
      const all = await storage.queryAlerts({ sourceIp: '172.31.16.0/20' });
      const page = await storage.queryAlerts({ sourceIp: '172.31.16.0/20', limit: 1, offset: 1 });
      expect(page.map((a) => a.id)).toEqual([all[1].id]);
    });

    it('matches IPv6 ranges and combines with the country', async () => {
      const v6 = await storage.queryAlerts({ sourceIp: '2001:db8:42::/48' });
      expect(v6.map((a) => a.sourceIp)).toEqual(['2001:db8:42::1']);

      const fr = await storage.queryAlerts({ sourceIp: '172.31.0.0/16', sourceCountry: 'FR' });
      expect(fr).toHaveLength(3);
    });

    it('lists the source countries for the filter dropdown', async () => {
      const stats = await storage.getStats();
      const codes = stats.allCountries.map((c) => c.country);
      expect(codes).toEqual(expect.arrayContaining(['FR', 'DE']));
      expect(stats.allCountries.every((c) => typeof c.count === 'number')).toBe(true);
    });
  });

  describe('Date Range Queries', () => {
    const storage = createStorage();

    it('should query alerts since a date', async () => {
      const now = new Date();
      const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);

      const alert = createTestAlert({
        uuid: `test-since-${Date.now()}`,
        source: { scope: 'ip', value: '10.1.0.1', ip: '10.1.0.1', cn: 'CA' },
      });

      await storage.storeAlerts([alert], [{ filtered: false, matchedFilters: [] }], undefined);

      const results = await storage.queryAlerts({ since: oneHourAgo });
      expect(results.length).toBeGreaterThanOrEqual(1);
    });

    it('should get stats with time filter', async () => {
      const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
      const stats = await storage.getStats(oneHourAgo);

      expect(stats).toHaveProperty('total');
      expect(stats).toHaveProperty('timeBounds');
    });
  });

  describe('Filter rule names', () => {
    const storage = createStorage();
    // The database is shared by the whole suite: use rule names of our own
    const ruleA = `rule-a-${Date.now()}`;
    const ruleB = `rule-b-${Date.now()}`;
    const matched = (...names: string[]) => ({
      filtered: true,
      matchedFilters: names.map((filterName) => ({ matched: true, filterName, reason: 'r' })),
    });

    it('stores matched rule names, filters and counts alerts by rule', async () => {
      await storage.storeAlerts(
        [createTestAlert(), createTestAlert(), createTestAlert(), createTestAlert()],
        [matched(ruleA), matched(ruleA, ruleB), matched(`${ruleA}-other`), matched()] as never,
        undefined
      );
      await storage.recordManualBanAuditEvent({
        ip: '10.9.9.9',
        scope: 'ip',
        comment: 'manual',
        server: 'lapi',
        duration: '4h',
      });

      const byA = await storage.queryAlerts({ rule: ruleA });
      expect(byA).toHaveLength(2);
      expect(JSON.parse(byA.find((a) => a.filterRules?.includes(ruleB))!.filterRules!)).toEqual([
        ruleA,
        ruleB,
      ]);
      expect(await storage.queryAlerts({ rule: ruleB })).toHaveLength(1);

      const stats = await storage.getFilterRuleStats(new Date(Date.now() - 60 * 60 * 1000));
      const count = (name: string) => stats.byRule.find((r) => r.name === name)?.count;
      expect(count(ruleA)).toBe(2);
      expect(count(ruleB)).toBe(1);
      expect(typeof stats.total).toBe('number');
      expect(stats.byRule.find((r) => r.name === ruleA)?.lastMatchedAt).toEqual(expect.any(String));
    });
  });

  describe('Time Distribution Statistics', () => {
    const storage = createStorage();

    it('should get time distribution stats', async () => {
      // First store some test alerts
      const alerts = [
        createTestAlert({
          uuid: `test-dist-1-${Date.now()}`,
          source: { scope: 'ip', value: '10.2.0.1', ip: '10.2.0.1', cn: 'US' },
          scenario: 'test/scenario-a',
        }),
        createTestAlert({
          uuid: `test-dist-2-${Date.now()}`,
          source: { scope: 'ip', value: '10.2.0.2', ip: '10.2.0.2', cn: 'FR' },
          scenario: 'test/scenario-b',
        }),
      ];

      await storage.storeAlerts(
        alerts,
        alerts.map(() => ({ filtered: false, matchedFilters: [] })),
        undefined
      );

      const stats = await storage.getTimeDistributionStats();

      // Verify structure
      expect(stats).toHaveProperty('byDayOfWeek');
      expect(stats).toHaveProperty('byHourOfDay');
      expect(stats).toHaveProperty('byCountry');
      expect(stats).toHaveProperty('byScenario');
      expect(stats).toHaveProperty('dailyTrend');
      expect(stats).toHaveProperty('totalAlerts');
      expect(stats).toHaveProperty('dateRange');

      // Verify arrays
      expect(Array.isArray(stats.byDayOfWeek)).toBe(true);
      expect(Array.isArray(stats.byHourOfDay)).toBe(true);
      expect(Array.isArray(stats.byCountry)).toBe(true);
      expect(Array.isArray(stats.byScenario)).toBe(true);
      expect(Array.isArray(stats.dailyTrend)).toBe(true);

      // Verify totalAlerts is a number
      expect(typeof stats.totalAlerts).toBe('number');
      expect(stats.totalAlerts).toBeGreaterThanOrEqual(2);

      // Verify dateRange
      expect(stats.dateRange).toHaveProperty('from');
      expect(stats.dateRange).toHaveProperty('to');
    });

    it('should return correct day of week structure', async () => {
      const stats = await storage.getTimeDistributionStats();

      // Each day entry should have day, dayName, and count
      for (const day of stats.byDayOfWeek) {
        expect(day).toHaveProperty('day');
        expect(day).toHaveProperty('dayName');
        expect(day).toHaveProperty('count');
        expect(typeof day.day).toBe('number');
        expect(day.day).toBeGreaterThanOrEqual(0);
        expect(day.day).toBeLessThanOrEqual(6);
        expect(typeof day.dayName).toBe('string');
        expect(typeof day.count).toBe('number');
      }
    });

    it('should return correct hour of day structure', async () => {
      const stats = await storage.getTimeDistributionStats();

      // Each hour entry should have hour and count
      for (const hour of stats.byHourOfDay) {
        expect(hour).toHaveProperty('hour');
        expect(hour).toHaveProperty('count');
        expect(typeof hour.hour).toBe('number');
        expect(hour.hour).toBeGreaterThanOrEqual(0);
        expect(hour.hour).toBeLessThanOrEqual(23);
        expect(typeof hour.count).toBe('number');
      }
    });

    it('should return correct country structure', async () => {
      const stats = await storage.getTimeDistributionStats();

      // Each country entry should have countryCode, countryName, and count
      for (const country of stats.byCountry) {
        expect(country).toHaveProperty('countryCode');
        expect(country).toHaveProperty('countryName');
        expect(country).toHaveProperty('count');
        expect(typeof country.countryCode).toBe('string');
        expect(typeof country.countryName).toBe('string');
        expect(typeof country.count).toBe('number');
      }
    });

    it('should filter by since date', async () => {
      const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
      const stats = await storage.getTimeDistributionStats(oneHourAgo);

      expect(stats).toHaveProperty('totalAlerts');
      expect(typeof stats.totalAlerts).toBe('number');
    });
  });

  describe('Decision Statistics', () => {
    const storage = createStorage();

    it('should get decision stats', async () => {
      // First store some test alerts with decisions
      const alerts = [
        createTestAlert({
          uuid: `test-dec-stats-1-${Date.now()}`,
          source: { scope: 'ip', value: '10.10.0.1', ip: '10.10.0.1', cn: 'US' },
          scenario: 'crowdsecurity/http-bad-user-agent',
          decisions: [
            {
              uuid: `dec-stats-1-${Date.now()}`,
              origin: 'crowdsec',
              type: 'ban',
              scope: 'ip',
              value: '10.10.0.1',
              duration: '4h',
              scenario: 'crowdsecurity/http-bad-user-agent',
              simulated: false,
            },
          ],
        }),
        createTestAlert({
          uuid: `test-dec-stats-2-${Date.now()}`,
          source: { scope: 'ip', value: '10.10.0.2', ip: '10.10.0.2', cn: 'FR' },
          scenario: 'crowdsecurity/ssh-bf',
          decisions: [
            {
              uuid: `dec-stats-2-${Date.now()}`,
              origin: 'crowdsec',
              type: 'ban',
              scope: 'ip',
              value: '10.10.0.2',
              duration: '24h',
              scenario: 'crowdsecurity/ssh-bf',
              simulated: false,
            },
          ],
        }),
      ];

      await storage.storeAlerts(
        alerts,
        alerts.map(() => ({ filtered: false, matchedFilters: [] })),
        undefined
      );

      const stats = await storage.getDecisionStats();

      // Verify structure
      expect(stats).toHaveProperty('totalDecisions');
      expect(stats).toHaveProperty('byDayOfWeek');
      expect(stats).toHaveProperty('byHourOfDay');
      expect(stats).toHaveProperty('byDurationCategory');
      expect(stats).toHaveProperty('topScenarios');
      expect(stats).toHaveProperty('byCountry');

      // Verify types
      expect(typeof stats.totalDecisions).toBe('number');
      expect(stats.totalDecisions).toBeGreaterThanOrEqual(2);
      expect(Array.isArray(stats.byDayOfWeek)).toBe(true);
      expect(Array.isArray(stats.byHourOfDay)).toBe(true);
      expect(Array.isArray(stats.byDurationCategory)).toBe(true);
      expect(Array.isArray(stats.topScenarios)).toBe(true);
      expect(Array.isArray(stats.byCountry)).toBe(true);
    });

    it('should return correct day of week structure for decisions', async () => {
      const stats = await storage.getDecisionStats();

      for (const day of stats.byDayOfWeek) {
        expect(day).toHaveProperty('day');
        expect(day).toHaveProperty('dayName');
        expect(day).toHaveProperty('count');
        expect(typeof day.day).toBe('number');
        expect(day.day).toBeGreaterThanOrEqual(0);
        expect(day.day).toBeLessThanOrEqual(6);
        expect(typeof day.dayName).toBe('string');
        expect(typeof day.count).toBe('number');
      }
    });

    it('should return correct hour of day structure for decisions', async () => {
      const stats = await storage.getDecisionStats();

      for (const hour of stats.byHourOfDay) {
        expect(hour).toHaveProperty('hour');
        expect(hour).toHaveProperty('count');
        expect(typeof hour.hour).toBe('number');
        expect(hour.hour).toBeGreaterThanOrEqual(0);
        expect(hour.hour).toBeLessThanOrEqual(23);
        expect(typeof hour.count).toBe('number');
      }
    });

    it('should return correct duration category structure', async () => {
      const stats = await storage.getDecisionStats();

      for (const category of stats.byDurationCategory) {
        expect(category).toHaveProperty('category');
        expect(category).toHaveProperty('count');
        expect(typeof category.category).toBe('string');
        expect(['<1h', '1-24h', '1-7d', '>7d']).toContain(category.category);
        expect(typeof category.count).toBe('number');
      }
    });

    it('should return correct scenario structure for decisions', async () => {
      const stats = await storage.getDecisionStats();

      for (const scenario of stats.topScenarios) {
        expect(scenario).toHaveProperty('scenario');
        expect(scenario).toHaveProperty('count');
        expect(typeof scenario.scenario).toBe('string');
        expect(typeof scenario.count).toBe('number');
      }
    });

    it('should return correct country structure for decisions', async () => {
      const stats = await storage.getDecisionStats();

      for (const country of stats.byCountry) {
        expect(country).toHaveProperty('countryCode');
        expect(country).toHaveProperty('countryName');
        expect(country).toHaveProperty('count');
        expect(typeof country.countryCode).toBe('string');
        expect(typeof country.countryName).toBe('string');
        expect(typeof country.count).toBe('number');
      }
    });

    it('should filter decision stats by since date', async () => {
      const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
      const stats = await storage.getDecisionStats(oneHourAgo);

      expect(stats).toHaveProperty('totalDecisions');
      expect(typeof stats.totalDecisions).toBe('number');
    });
  });

  describe('Audit log', () => {
    const storage = createStorage();
    const actor = `audit-${Date.now()}@example.com`;
    const ip = '198.51.100.250';

    it('records and lists manual bans and unbans with server, type and duration', async () => {
      const banId = await storage.recordManualBanAuditEvent({
        ip,
        scope: 'ip',
        comment: 'pg ban',
        server: 'lapi-pg',
        duration: '2h',
        type: 'captcha',
        actor,
      });
      const unbanId = await storage.recordUnbanEvent({
        ip,
        scope: 'ip',
        comment: 'pg unban',
        server: 'lapi-pg',
        decisionId: 1,
        actor,
      });
      // A regular alert on the same IP never shows up in the audit log.
      await storage.storeAlerts(
        [createTestAlert({ source: { scope: 'ip', value: ip, ip } })],
        [{ filtered: false, matchedFilters: [] }]
      );

      const page = await storage.queryAuditLog({ actor, limit: 10 });
      expect(page.total).toBe(2);
      expect(typeof page.total).toBe('number');
      expect(page.items.map((i) => i.id).sort()).toEqual([banId, unbanId].sort());
      expect(page.items.find((i) => i.id === banId)).toMatchObject({
        action: 'ban',
        ip,
        server: 'lapi-pg',
        type: 'captcha',
        duration: '2h',
        reason: 'pg ban',
      });
      expect(page.items.find((i) => i.id === unbanId)).toMatchObject({
        action: 'unban',
        server: 'lapi-pg',
        type: null,
        duration: null,
      });

      const unbans = await storage.queryAuditLog({ actor, action: 'unban', ip });
      expect(unbans.items.map((i) => i.id)).toEqual([unbanId]);

      expect(await storage.getAuditActors()).toContain(actor);
    });
  });

  // Keep last: these tests close and reopen the shared database
  describe('Startup migrations', () => {
    const bouncerName = `dedup-${Date.now()}`;
    const connect = async () => {
      const { default: pg } = await import('pg');
      const { host, port, database, user, password, ssl, ssl_reject_unauthorized } =
        createTestConfig().storage.postgres!;
      const client = new pg.Client({
        host,
        port,
        database,
        user,
        password,
        ssl: ssl ? { rejectUnauthorized: ssl_reject_unauthorized } : false,
      });
      await client.connect();
      return client;
    };
    const restart = async () => {
      await closeDatabase();
      await initializeDatabase(createTestConfig(), logger);
    };

    it('removes duplicate metrics and creates the unique index when it is missing', async () => {
      const client = await connect();
      try {
        await client.query('DROP INDEX bouncer_metrics_unique');
        const { rows: inserted } = await client.query(
          `INSERT INTO bouncer_metrics
             (lapi_server_name, component_kind, bouncer_name, collected_at, metrics_json)
           SELECT 'srv', 'remediation', $1::text, t, '[]'
           FROM unnest(ARRAY[1, 2, 1, 1, 2, 3]) WITH ORDINALITY AS u(t, n)
           ORDER BY n
           RETURNING id`,
          [bouncerName]
        );

        await restart();

        const { rows } = await client.query(
          'SELECT id FROM bouncer_metrics WHERE bouncer_name = $1 ORDER BY id',
          [bouncerName]
        );
        expect(rows).toEqual([inserted[0], inserted[1], inserted[5]]);
        const index = await client.query(`SELECT to_regclass('bouncer_metrics_unique') AS name`);
        expect(index.rows[0].name).toBe('bouncer_metrics_unique');
      } finally {
        await client.query('DELETE FROM bouncer_metrics WHERE bouncer_name = $1', [bouncerName]);
        await client.end();
        await restart(); // restores the index if the test failed before
      }
    });

    it('does not run the deduplication when the unique index exists', async () => {
      const client = await connect();
      try {
        // A statement trigger fires even when the DELETE matches no row
        await client.query(`
          CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql
          AS $$ BEGIN RAISE EXCEPTION 'dedup ran'; END $$;
          CREATE TRIGGER refuse_delete BEFORE DELETE ON bouncer_metrics
          FOR EACH STATEMENT EXECUTE FUNCTION refuse_delete();
        `);

        await expect(restart()).resolves.toBeUndefined();
      } finally {
        await client.query('DROP FUNCTION IF EXISTS refuse_delete() CASCADE');
        await client.end();
        await restart();
      }
    });

    it('fails instead of waiting for a lock, without leaking lock_timeout', async ({
      onTestFinished,
    }) => {
      const { default: pg } = await import('pg');
      await closeDatabase();
      const blocker = await connect();
      onTestFinished(async () => {
        await blocker.end(); // releases the lock
        await closePostgres();
        await initializeDatabase(createTestConfig(), logger);
      });
      const initial = (await blocker.query('SHOW lock_timeout')).rows[0];
      await blocker.query('BEGIN; LOCK TABLE bouncer_metrics IN ACCESS EXCLUSIVE MODE');

      const spy = vi.spyOn(pg.Pool.prototype, 'connect');
      onTestFinished(() => spy.mockRestore());
      await expect(
        initializePostgres(createTestConfig().storage.postgres!, logger, { lockTimeoutMs: 200 })
      ).rejects.toThrow(/waited more than 200 ms for a lock/);

      const pool = spy.mock.contexts[0] as InstanceType<typeof pg.Pool>;
      spy.mockRestore();
      expect(pool.totalCount).toBeGreaterThan(0);
      const clients = await Promise.all(
        Array.from({ length: pool.totalCount }, () => pool.connect())
      );
      for (const client of clients) {
        expect((await client.query('SHOW lock_timeout')).rows[0]).toEqual(initial);
        client.release();
      }
    }, 10_000);
  });
});
