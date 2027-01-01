import { describe, it, expect, beforeAll, beforeEach, afterAll, afterEach, vi } from 'vitest';
import { mkdirSync, writeFileSync, rmSync, existsSync } from 'fs';
import { join } from 'path';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  loadAnalyzersFromDirectory,
  parseAnalyzersGlobalConfig,
  parseDuration,
  resolveSource,
  type AnalyzerConfig,
  type Source,
} from '../src/analyzers/config.js';
import { analyze, isWhitelisted } from '../src/analyzers/detection.js';
import { initializeAnalyzerEngine } from '../src/analyzers/index.js';
import { pushDecisions, toDecisionValue } from '../src/analyzers/pusher.js';
import { createAnalyzerStorage } from '../src/analyzers/storage.js';
import { clearTokenCache } from '../src/auth/machineToken.js';
import type { Config, LapiServer } from '../src/config/index.js';
import { closeDatabase, getDatabaseContext, initializeDatabase } from '../src/db/index.js';
import { createLogger } from '../src/logging.js';
import type { LogEntry } from '../src/analyzers/sources/loki.js';

const TEST_DIR = join(process.cwd(), 'tests', 'fixtures', 'analyzers.d');

describe('Analyzer Config', () => {
  beforeEach(() => {
    if (existsSync(TEST_DIR)) {
      rmSync(TEST_DIR, { recursive: true });
    }
    mkdirSync(TEST_DIR, { recursive: true });
  });

  afterEach(() => {
    if (existsSync(TEST_DIR)) {
      rmSync(TEST_DIR, { recursive: true });
    }
    delete process.env.TEST_GRAFANA_TOKEN;
  });

  describe('loadAnalyzersFromDirectory', () => {
    it('should return empty array for non-existent directory', () => {
      const result = loadAnalyzersFromDirectory('/nonexistent/path');
      expect(result.analyzers).toEqual([]);
      expect(result.errors).toEqual([]);
    });

    it('should load valid analyzer config', () => {
      writeFileSync(
        join(TEST_DIR, 'test-analyzer.yaml'),
        `id: test-analyzer
name: Test Analyzer
enabled: true
version: "1.0.0"

schedule:
  interval: "1h"
  lookback: "1h"

source:
  ref: "grafana-test"
  query: '{app="test"}'
  max_lines: 1000

extraction:
  format: json
  fields:
    source_ip: "remote_ip"
    username: "user"

detection:
  groupby: source_ip
  distinct: username
  threshold: 5
  operator: ">="

decision:
  type: ban
  duration: "24h"
  scope: ip
  scenario: "test/analyzer"
  reason: "Test detection"

targets:
  - all
`
      );

      const result = loadAnalyzersFromDirectory(TEST_DIR);

      expect(result.analyzers).toHaveLength(1);
      expect(result.errors).toEqual([]);
      expect(result.analyzers[0]).toMatchObject({
        id: 'test-analyzer',
        name: 'Test Analyzer',
        enabled: true,
        schedule: { interval: '1h', lookback: '1h' },
        detection: { groupby: 'source_ip', distinct: 'username', threshold: 5 },
      });
    });

    it('should report errors for invalid analyzer config', () => {
      writeFileSync(
        join(TEST_DIR, 'invalid.yaml'),
        `id: invalid
name: Invalid
# Missing required fields
`
      );

      const result = loadAnalyzersFromDirectory(TEST_DIR);

      expect(result.analyzers).toHaveLength(0);
      expect(result.errors).toHaveLength(1);
      expect(result.errors[0].file).toBe('invalid.yaml');
    });

    it('should report an error for an interval that exceeds the timer limit', () => {
      writeFileSync(
        join(TEST_DIR, 'too-long.yaml'),
        `id: too-long
name: Too long
schedule:
  interval: "30d"
  lookback: "1h"
source:
  ref: grafana-test
  query: '{app="test"}'
extraction:
  fields:
    ip: source_ip
detection:
  groupby: ip
  threshold: 10
decision:
  duration: "1h"
  scenario: "test/too-long"
  reason: "Test"
`
      );

      const result = loadAnalyzersFromDirectory(TEST_DIR);

      expect(result.analyzers).toHaveLength(0);
      expect(result.errors).toHaveLength(1);
      expect(result.errors[0].file).toBe('too-long.yaml');
      expect(result.errors[0].error).toMatch(/Duration must be at most/);
    });

    it('should ignore files starting with underscore or dot', () => {
      writeFileSync(
        join(TEST_DIR, '_disabled.yaml'),
        `id: disabled
name: Disabled
`
      );
      writeFileSync(
        join(TEST_DIR, '.hidden.yaml'),
        `id: hidden
name: Hidden
`
      );

      const result = loadAnalyzersFromDirectory(TEST_DIR);

      expect(result.analyzers).toHaveLength(0);
      expect(result.errors).toHaveLength(0);
    });

    it('should interpolate environment variables', () => {
      process.env.TEST_GRAFANA_TOKEN = 'secret-token';

      writeFileSync(
        join(TEST_DIR, 'env-test.yaml'),
        `id: env-test
name: Env Test
enabled: true

schedule:
  interval: "1h"
  lookback: "1h"

source:
  ref: "grafana-\${TEST_GRAFANA_TOKEN}"
  query: '{app="test"}'

extraction:
  format: json
  fields:
    ip: "source_ip"

detection:
  groupby: ip
  threshold: 10

decision:
  type: ban
  duration: "1h"
  scenario: "test/env"
  reason: "Test"
`
      );

      const result = loadAnalyzersFromDirectory(TEST_DIR);

      expect(result.analyzers).toHaveLength(1);
      expect(result.analyzers[0].source.ref).toBe('grafana-secret-token');
    });
  });

  describe('parseDuration', () => {
    it('should parse seconds', () => {
      expect(parseDuration('30s')).toBe(30000);
    });

    it('should parse minutes', () => {
      expect(parseDuration('5m')).toBe(300000);
    });

    it('should parse hours', () => {
      expect(parseDuration('3h')).toBe(10800000);
    });

    it('should parse days', () => {
      expect(parseDuration('1d')).toBe(86400000);
    });

    it('should throw for invalid format', () => {
      expect(() => parseDuration('invalid')).toThrow('Invalid duration format');
      expect(() => parseDuration('10x')).toThrow('Invalid duration format');
      expect(() => parseDuration('')).toThrow('Invalid duration format');
    });

    it('should reject durations that are unsafe integers', () => {
      expect(parseDuration('24d')).toBe(24 * 86400000); // 2073600000 <= 2^31-1
      // Lookbacks and decision durations may legitimately exceed a timer delay.
      expect(parseDuration('30d')).toBe(30 * 86400000);
      for (const d of ['700000000000000s', '9'.repeat(400) + 's']) {
        expect(() => parseDuration(d)).toThrow(/Invalid duration/);
      }
    });
  });

  describe('parseAnalyzersGlobalConfig', () => {
    it('should parse empty config with defaults', () => {
      const config = parseAnalyzersGlobalConfig({});

      expect(config.enabled).toBe(false);
      expect(config.config_dir).toBe('./config/analyzers.d');
      expect(config.default_interval).toBe('3h');
      expect(config.whitelist).toEqual([]);
      expect(config.sources).toEqual({});
    });

    it('should parse full config', () => {
      const config = parseAnalyzersGlobalConfig({
        enabled: true,
        config_dir: './custom/analyzers',
        whitelist: ['10.0.0.0/8', '192.168.1.1'],
        sources: {
          'grafana-prod': {
            type: 'loki',
            grafana_url: 'https://grafana.example.com',
            token: 'test-token',
            datasource_uid: 'loki-1',
          },
        },
      });

      expect(config.enabled).toBe(true);
      expect(config.config_dir).toBe('./custom/analyzers');
      expect(config.whitelist).toEqual(['10.0.0.0/8', '192.168.1.1']);
      expect(config.sources['grafana-prod']).toBeDefined();
    });

    it('should reject an interval that exceeds the timer limit', () => {
      expect(() => parseAnalyzersGlobalConfig({ default_interval: '25d' })).toThrow();
      expect(() => parseAnalyzersGlobalConfig({ default_interval: '9000000000s' })).toThrow();
      expect(parseAnalyzersGlobalConfig({ default_interval: '24d' }).default_interval).toBe('24d');
      // A lookback is not a timer delay: a 30-day window stays valid.
      expect(parseAnalyzersGlobalConfig({ default_lookback: '30d' }).default_lookback).toBe('30d');
    });

    it('should reject invalid whitelist entries', () => {
      expect(() => parseAnalyzersGlobalConfig({ whitelist: ['10.0.0.0/0x10'] })).toThrow(
        /Whitelist entries/
      );
      expect(() => parseAnalyzersGlobalConfig({ whitelist: ['not-an-ip'] })).toThrow();
      expect(() => parseAnalyzersGlobalConfig({ whitelist: ['2001:db8::/129'] })).toThrow();
      expect(() =>
        parseAnalyzersGlobalConfig({ whitelist: ['10.0.0.0/8', '::1', 'fc00::/7'] })
      ).not.toThrow();
    });
  });

  describe('resolveSource', () => {
    it('should resolve existing source', () => {
      const sources: Record<string, Source> = {
        'grafana-prod': {
          type: 'loki',
          grafana_url: 'https://grafana.example.com',
          token: 'token',
          datasource_uid: 'loki-1',
        },
      };

      const result = resolveSource('grafana-prod', sources);
      expect(result).toEqual(sources['grafana-prod']);
    });

    it('should return null for non-existent source', () => {
      const result = resolveSource('non-existent', {});
      expect(result).toBeNull();
    });
  });
});

describe('Whitelist and CIDR matching', () => {
  describe('isWhitelisted', () => {
    it('should match exact IPv4 address', () => {
      expect(isWhitelisted('192.168.1.1', ['192.168.1.1'])).toBe(true);
      expect(isWhitelisted('192.168.1.2', ['192.168.1.1'])).toBe(false);
    });

    it('should match IPv4 CIDR range', () => {
      expect(isWhitelisted('10.0.0.1', ['10.0.0.0/8'])).toBe(true);
      expect(isWhitelisted('10.255.255.255', ['10.0.0.0/8'])).toBe(true);
      expect(isWhitelisted('11.0.0.1', ['10.0.0.0/8'])).toBe(false);
    });

    it('should match IPv4 /16 CIDR', () => {
      expect(isWhitelisted('172.16.0.1', ['172.16.0.0/12'])).toBe(true);
      expect(isWhitelisted('172.31.255.255', ['172.16.0.0/12'])).toBe(true);
      expect(isWhitelisted('172.32.0.1', ['172.16.0.0/12'])).toBe(false);
    });

    it('should match IPv4 /24 CIDR', () => {
      expect(isWhitelisted('192.168.1.1', ['192.168.1.0/24'])).toBe(true);
      expect(isWhitelisted('192.168.1.254', ['192.168.1.0/24'])).toBe(true);
      expect(isWhitelisted('192.168.2.1', ['192.168.1.0/24'])).toBe(false);
    });

    it('should match exact IPv6 address', () => {
      expect(isWhitelisted('::1', ['::1'])).toBe(true);
      expect(isWhitelisted('::2', ['::1'])).toBe(false);
    });

    it('should match IPv6 CIDR range', () => {
      expect(isWhitelisted('fc00::1', ['fc00::/7'])).toBe(true);
      expect(isWhitelisted('fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', ['fc00::/7'])).toBe(true);
      expect(isWhitelisted('2001:db8::1', ['fc00::/7'])).toBe(false);
    });

    it('should match against multiple whitelist entries', () => {
      const whitelist = ['10.0.0.0/8', '192.168.0.0/16', '172.16.0.0/12'];
      expect(isWhitelisted('10.1.2.3', whitelist)).toBe(true);
      expect(isWhitelisted('192.168.100.1', whitelist)).toBe(true);
      expect(isWhitelisted('172.20.0.1', whitelist)).toBe(true);
      expect(isWhitelisted('8.8.8.8', whitelist)).toBe(false);
    });

    it('should return false for invalid IP', () => {
      expect(isWhitelisted('not-an-ip', ['10.0.0.0/8'])).toBe(false);
      expect(isWhitelisted('', ['10.0.0.0/8'])).toBe(false);
    });

    it('should return false for empty whitelist', () => {
      expect(isWhitelisted('10.0.0.1', [])).toBe(false);
    });

    it('should not match IPv4 against IPv6 CIDR', () => {
      expect(isWhitelisted('10.0.0.1', ['fc00::/7'])).toBe(false);
    });

    it('should not honour malformed CIDR prefixes', () => {
      for (const entry of [
        '10.0.0.0/0x10',
        '10.0.0.0/-0',
        '10.0.0.0/1e1',
        '10.0.0.0/ 8',
        '10.0.0.0/8abc',
        '10.0.0.0/08',
      ]) {
        expect(isWhitelisted('10.1.2.3', [entry])).toBe(false);
      }
    });

    it('should not turn "/-0" into /0', () => {
      expect(isWhitelisted('2001:db8::1', ['::ffff:192.168.1.0/-0'])).toBe(false);
    });

    it('should not throw on a zone index right after "::" in the address', () => {
      expect(() => isWhitelisted('fe80::%eth0', ['fc00::/7'])).not.toThrow();
      expect(isWhitelisted('fe80::%eth0', ['fe80::/10'])).toBe(true);
    });

    it('should not throw on a zone index right after "::" in a CIDR base', () => {
      expect(() => isWhitelisted('2001:db8::1', ['fe80::%eth0/64'])).not.toThrow();
    });

    it('should match other spellings of the same bare IPv6 address', () => {
      expect(isWhitelisted('0:0:0:0:0:0:0:1', ['::1'])).toBe(true);
      expect(isWhitelisted('2001:db8::1', ['2001:DB8::1'])).toBe(true);
      expect(isWhitelisted('fe80::1%eth0', ['FE80::1'])).toBe(true);
      expect(isWhitelisted('::ffff:c0a8:101', ['::ffff:192.168.1.1'])).toBe(true);
      expect(isWhitelisted('2001:db8::2', ['2001:db8::1'])).toBe(false);
    });

    it('should not match IPv6 against IPv4 CIDR', () => {
      expect(isWhitelisted('::1', ['10.0.0.0/8'])).toBe(false);
    });

    it('should reject a malformed IPv6 group instead of throwing', () => {
      // net.isIPv6 accepts a zone index after "::"; the zone is not part of the
      // address, so it must not reach the group parser (and must not throw).
      expect(() => isWhitelisted('fe80::%eth0', ['fe80::/10'])).not.toThrow();
      expect(isWhitelisted('fe80::%eth0', ['fe80::/10'])).toBe(true);
    });

    it('should ignore a malformed whitelist entry instead of throwing', () => {
      expect(() => isWhitelisted('10.0.0.1', ['2001:db8:0gg0::/64'])).not.toThrow();
      expect(isWhitelisted('10.0.0.1', ['2001:db8:0gg0::/64'])).toBe(false);
    });

    it('should match a bare IPv6 entry against a compressed or full group IP', () => {
      expect(isWhitelisted('2001:db8::1', ['2001:0db8:0000:0000:0000:0000:0000:0001'])).toBe(true);
      expect(isWhitelisted('2001:0DB8:0:0:0:0:0:1', ['2001:db8::1'])).toBe(true);
      expect(isWhitelisted('2001:db8::1:0', ['2001:db8::1'])).toBe(false);
    });

    it('should skip invalid entries and still honour the valid ones', () => {
      const whitelist = [
        'not-an-ip',
        '10.0.0.0/33',
        '2001:db8:0gg0::/64',
        '010.0.0.1',
        '10.0.0.0/8/8',
        '',
        '192.168.0.0/16',
        '2001:db8::/32',
        '::/129',
        '203.0.113.7',
      ];
      expect(() => isWhitelisted('10.0.0.1', whitelist)).not.toThrow();
      expect(isWhitelisted('10.0.0.1', whitelist)).toBe(false);
      expect(isWhitelisted('192.168.3.4', whitelist)).toBe(true);
      expect(isWhitelisted('2001:db8:ffff::1', whitelist)).toBe(true);
      expect(isWhitelisted('203.0.113.7', whitelist)).toBe(true);
      expect(isWhitelisted('203.0.113.8', whitelist)).toBe(false);
    });

    it('should match IPv6 ranges whose base has an embedded IPv4 tail', () => {
      expect(isWhitelisted('::ffff:10.1.2.3', ['::ffff:10.0.0.0/104'])).toBe(true);
      expect(isWhitelisted('::ffff:a01:203', ['0:0:0:0:0:ffff:10.0.0.0/104'])).toBe(true);
      expect(isWhitelisted('::ffff:11.1.2.3', ['::ffff:10.0.0.0/104'])).toBe(false);
    });

    it('should match IPv4 and IPv4-mapped spellings of the same address', () => {
      const spellings = ['10.1.2.3', '::ffff:10.1.2.3', '::FFFF:a01:203', '0:0:0:0:0:ffff:a01:203'];
      for (const ip of spellings) {
        for (const entry of [...spellings, '10.0.0.0/8', '::ffff:10.0.0.0/104']) {
          expect(isWhitelisted(ip, [entry]), `${ip} in ${entry}`).toBe(true);
        }
        for (const entry of ['11.0.0.0/8', '::ffff:11.0.0.0/104', '::10.1.2.3', 'fc00::/7']) {
          expect(isWhitelisted(ip, [entry]), `${ip} in ${entry}`).toBe(false);
        }
      }
      // A mapped address still matches a wide IPv6 range, as before.
      expect(isWhitelisted('::ffff:10.1.2.3', ['::/0'])).toBe(true);
      expect(isWhitelisted('::10.1.2.3', ['10.0.0.0/8'])).toBe(false);
    });

    it('should apply /0 to its own address family only', () => {
      expect(isWhitelisted('203.0.113.7', ['0.0.0.0/0'])).toBe(true);
      expect(isWhitelisted('::1', ['0.0.0.0/0'])).toBe(false);
      expect(isWhitelisted('2001:db8::1', ['::/0'])).toBe(true);
      expect(isWhitelisted('203.0.113.7', ['::/0'])).toBe(false);
    });

    it('should refuse group IPs that are not strictly valid', () => {
      const whitelist = ['10.0.0.0/8', '::/0'];
      for (const ip of ['010.0.0.1', '10.0.0.1 ', ' 10.0.0.1', '2001:db8::0gg0', ' 10.0.0.1/8']) {
        expect(isWhitelisted(ip, whitelist)).toBe(false);
      }
    });

    it('should whitelist a group range that overlaps an entry', () => {
      const whitelist = ['10.0.0.0/8', '192.168.1.1', '2001:db8::/32'];
      for (const group of [
        '10.0.0.5/32',
        '10.0.0.1/8',
        '0.0.0.0/0',
        '::ffff:10.0.0.5/128',
        '192.168.0.0/16',
        '2001:db8:1::/48',
      ]) {
        expect(isWhitelisted(group, whitelist), group).toBe(true);
      }
      for (const group of ['11.0.0.0/24', '192.168.2.0/24', '2001:db9::/48', '10.0.0.0/33']) {
        expect(isWhitelisted(group, whitelist), group).toBe(false);
      }
    });

    it('should trim bare entries but not entries with a prefix, as before', () => {
      // Config validation rejects both; this only documents direct callers.
      expect(isWhitelisted('10.0.0.1', [' 10.0.0.1 '])).toBe(true);
      expect(isWhitelisted('10.0.0.1', [' 10.0.0.0/8'])).toBe(false);
      expect(isWhitelisted('10.0.0.1', ['10.0.0.0/8 '])).toBe(false);
    });

    it('should skip whitelist entries that are not strings', () => {
      // Config validation rejects them; this only covers direct callers.
      const whitelist = [null, 42, { cidr: '10.0.0.0/8' }, ['1.2.3.4'], '1.2.3.4'] as never[];
      expect(() => isWhitelisted('5.6.7.8', whitelist)).not.toThrow();
      expect(isWhitelisted('5.6.7.8', whitelist)).toBe(false);
      expect(isWhitelisted('1.2.3.4', whitelist)).toBe(true);
      expect(isWhitelisted('1.2.3.4', ['1.2.3.4', null] as never[])).toBe(true);
      expect(isWhitelisted('nope', [null] as never[])).toBe(false);
      const logs: LogEntry[] = [
        { raw: '', timestamp: '', fields: { source_ip: '1.2.3.4', username: 'a' } },
        { raw: '', timestamp: '', fields: { source_ip: '5.6.7.8', username: 'b' } },
      ];
      const result = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 1, operator: '>=' },
        whitelist
      );
      expect(result.whitelistedCount).toBe(1);
      expect(result.alerts.map((a) => a.groupValue)).toEqual(['5.6.7.8']);
      expect(
        analyze([], { groupby: 'source_ip', distinct: 'username', threshold: 1 }, whitelist)
          .alertCount
      ).toBe(0);
    });
  });
});

describe('Detection Logic', () => {
  describe('analyze', () => {
    const createLogEntry = (sourceIp: string, username: string, timestamp?: string): LogEntry => ({
      raw: JSON.stringify({ source_ip: sourceIp, username }),
      timestamp: timestamp || new Date().toISOString(),
      fields: { source_ip: sourceIp, username },
    });

    it('should group by specified field and count distinct values', () => {
      const logs: LogEntry[] = [
        createLogEntry('1.2.3.4', 'user1'),
        createLogEntry('1.2.3.4', 'user2'),
        createLogEntry('1.2.3.4', 'user3'),
        createLogEntry('1.2.3.4', 'user1'), // duplicate
        createLogEntry('5.6.7.8', 'userA'),
      ];

      const result = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 2, operator: '>=' },
        []
      );

      expect(result.totalLogsAnalyzed).toBe(5);
      expect(result.totalGroups).toBe(2);
      expect(result.alertCount).toBe(1); // Only 1.2.3.4 has >= 2 distinct usernames
      expect(result.alerts[0].groupValue).toBe('1.2.3.4');
      expect(result.alerts[0].distinctCount).toBe(3);
      expect(result.alerts[0].totalCount).toBe(4);
    });

    it('should respect threshold and operator', () => {
      const logs: LogEntry[] = [
        createLogEntry('1.2.3.4', 'user1'),
        createLogEntry('1.2.3.4', 'user2'),
        createLogEntry('1.2.3.4', 'user3'),
        createLogEntry('5.6.7.8', 'userA'),
        createLogEntry('5.6.7.8', 'userB'),
      ];

      // Threshold 3, should only match 1.2.3.4
      const result1 = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 3, operator: '>=' },
        []
      );
      expect(result1.alertCount).toBe(1);
      expect(result1.alerts[0].groupValue).toBe('1.2.3.4');

      // Threshold 2, should match both
      const result2 = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 2, operator: '>=' },
        []
      );
      expect(result2.alertCount).toBe(2);
    });

    it('should filter out whitelisted IPs', () => {
      const logs: LogEntry[] = [
        createLogEntry('10.0.0.1', 'user1'),
        createLogEntry('10.0.0.1', 'user2'),
        createLogEntry('10.0.0.1', 'user3'),
        createLogEntry('8.8.8.8', 'userA'),
        createLogEntry('8.8.8.8', 'userB'),
        createLogEntry('8.8.8.8', 'userC'),
      ];

      const whitelist = ['10.0.0.0/8'];

      const result = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 2, operator: '>=' },
        whitelist
      );

      expect(result.alertCount).toBe(1);
      expect(result.whitelistedCount).toBe(1);
      expect(result.alerts[0].groupValue).toBe('8.8.8.8');
    });
    it('should count every whitelisted group across a mixed whitelist', () => {
      const logs: LogEntry[] = [
        createLogEntry('10.0.0.1', 'user1'),
        createLogEntry('10.0.0.2', 'user1'),
        createLogEntry('2001:db8::1', 'user1'),
        createLogEntry('2001:0db8:0:0:0:0:0:1', 'user2'),
        createLogEntry('::ffff:10.0.0.3', 'user1'),
        createLogEntry('8.8.8.8', 'user1'),
        createLogEntry('not-an-ip', 'user1'),
      ];

      const result = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 1, operator: '>=' },
        ['bogus', '10.0.0.0/8', '10.0.0.0/99', '2001:DB8::1']
      );

      // Groups are keyed by the raw value: the two spellings of 2001:db8::1
      // are two groups, both whitelisted.
      expect(result.totalGroups).toBe(7);
      expect(result.whitelistedCount).toBe(5);
      expect(result.alerts.map((a) => a.groupValue).sort()).toEqual(['8.8.8.8', 'not-an-ip']);
    });

    it('should count total entries when distinct is not specified', () => {
      const logs: LogEntry[] = [
        createLogEntry('1.2.3.4', 'user1'),
        createLogEntry('1.2.3.4', 'user1'),
        createLogEntry('1.2.3.4', 'user1'),
        createLogEntry('5.6.7.8', 'userA'),
      ];

      const result = analyze(
        logs,
        { groupby: 'source_ip', threshold: 2, operator: '>=' },
        []
      );

      expect(result.alertCount).toBe(1);
      expect(result.alerts[0].groupValue).toBe('1.2.3.4');
      expect(result.alerts[0].totalCount).toBe(3);
    });

    it('should track first and last seen timestamps', () => {
      const logs: LogEntry[] = [
        createLogEntry('1.2.3.4', 'user1', '2024-01-01T10:00:00Z'),
        createLogEntry('1.2.3.4', 'user2', '2024-01-01T12:00:00Z'),
        createLogEntry('1.2.3.4', 'user3', '2024-01-01T08:00:00Z'),
      ];

      const result = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 1, operator: '>=' },
        []
      );

      expect(result.alerts[0].firstSeen).toBe('2024-01-01T08:00:00Z');
      expect(result.alerts[0].lastSeen).toBe('2024-01-01T12:00:00Z');
    });

    it('should support different comparison operators', () => {
      const logs: LogEntry[] = [
        createLogEntry('1.2.3.4', 'user1'),
        createLogEntry('1.2.3.4', 'user2'),
        createLogEntry('5.6.7.8', 'userA'),
        createLogEntry('5.6.7.8', 'userB'),
        createLogEntry('5.6.7.8', 'userC'),
      ];

      // Greater than
      const resultGt = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 2, operator: '>' },
        []
      );
      expect(resultGt.alertCount).toBe(1);
      expect(resultGt.alerts[0].groupValue).toBe('5.6.7.8');

      // Equal
      const resultEq = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 2, operator: '==' },
        []
      );
      expect(resultEq.alertCount).toBe(1);
      expect(resultEq.alerts[0].groupValue).toBe('1.2.3.4');

      // Less than
      const resultLt = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 3, operator: '<' },
        []
      );
      expect(resultLt.alertCount).toBe(1);
      expect(resultLt.alerts[0].groupValue).toBe('1.2.3.4');
    });

    it('should skip logs without groupby field', () => {
      const logs: LogEntry[] = [
        { raw: '{}', timestamp: new Date().toISOString(), fields: { username: 'user1' } },
        createLogEntry('1.2.3.4', 'user1'),
        createLogEntry('1.2.3.4', 'user2'),
      ];

      const result = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 1, operator: '>=' },
        []
      );

      expect(result.totalLogsAnalyzed).toBe(3);
      expect(result.totalGroups).toBe(1);
    });

    it('should keep analyzing the other groups when one has a zone index', () => {
      const logs: LogEntry[] = [
        { raw: '{}', timestamp: '2026-01-01T00:00:00Z', fields: { source_ip: 'fe80::%eth0' } },
        ...Array.from({ length: 5 }, () => ({
          raw: '{}',
          timestamp: '2026-01-01T00:00:00Z',
          fields: { source_ip: '2001:db8::66' },
        })),
      ];

      const result = analyze(
        logs,
        { groupby: 'source_ip', threshold: 5, operator: '>=' },
        ['fc00::/7']
      );

      expect(result.alerts.map((a) => a.groupValue)).toEqual(['2001:db8::66']);
    });

    it('should return empty alerts when no threshold exceeded', () => {
      const logs: LogEntry[] = [
        createLogEntry('1.2.3.4', 'user1'),
        createLogEntry('5.6.7.8', 'userA'),
      ];

      const result = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 5, operator: '>=' },
        []
      );

      expect(result.alertCount).toBe(0);
      expect(result.alerts).toEqual([]);
    });

    it('should sort alerts by distinct count descending', () => {
      const logs: LogEntry[] = [
        createLogEntry('1.2.3.4', 'user1'),
        createLogEntry('1.2.3.4', 'user2'),
        createLogEntry('5.6.7.8', 'userA'),
        createLogEntry('5.6.7.8', 'userB'),
        createLogEntry('5.6.7.8', 'userC'),
        createLogEntry('5.6.7.8', 'userD'),
      ];

      const result = analyze(
        logs,
        { groupby: 'source_ip', distinct: 'username', threshold: 1, operator: '>=' },
        []
      );

      expect(result.alerts[0].groupValue).toBe('5.6.7.8'); // 4 distinct
      expect(result.alerts[1].groupValue).toBe('1.2.3.4'); // 2 distinct
    });
  });
});

describe('toDecisionValue', () => {
  it('writes IPv4-mapped addresses as IPv4 and keeps the other spellings', () => {
    expect(toDecisionValue('ip', '203.0.113.7')).toBe('203.0.113.7');
    expect(toDecisionValue('ip', '::ffff:203.0.113.7')).toBe('203.0.113.7');
    expect(toDecisionValue('ip', '::FFFF:cb00:7107')).toBe('203.0.113.7');
    expect(toDecisionValue('ip', '2001:DB8:0::1')).toBe('2001:DB8:0::1');
    expect(toDecisionValue('ip', 'fe80::1%eth0')).toBe('fe80::1');
  });

  it('refuses what is not an address', () => {
    for (const value of ['unknown', '', '010.0.0.1', ' 10.0.0.1', '10.0.0.1:25', '10.0.0.0/8']) {
      expect(toDecisionValue('ip', value), value).toBeNull();
    }
  });

  it('accepts addresses and CIDR ranges for the range scope', () => {
    expect(toDecisionValue('range', '203.0.113.7')).toBe('203.0.113.7');
    expect(toDecisionValue('range', '203.0.113.0/24')).toBe('203.0.113.0/24');
    expect(toDecisionValue('range', '::ffff:203.0.113.0/120')).toBe('203.0.113.0/24');
    expect(toDecisionValue('range', '2001:db8::/48')).toBe('2001:db8::/48');
    for (const value of ['unknown', '10.0.0.0/33', '10.0.0.0/8/8', ' 10.0.0.0/8']) {
      expect(toDecisionValue('range', value), value).toBeNull();
    }
  });
});

describe('toDecisionValue range width', () => {
  it('refuses ranges wider than the replication limits', () => {
    for (const value of ['0.0.0.0/0', '11.0.0.0/15', '::ffff:11.0.0.0/111', '::/0', '2001::/31']) {
      expect(toDecisionValue('range', value), value).toBeNull();
    }
    expect(toDecisionValue('range', '11.1.0.0/16')).toBe('11.1.0.0/16');
    expect(toDecisionValue('range', '2001:db8::/32')).toBe('2001:db8::/32');
  });
});

describe('Analyzer runs', () => {
  const API_KEY = 'test-api-key-analyzers';
  const SECRET = 'typed-password-';
  const lapi = {
    name: 'lapi-analyzers',
    url: 'http://lapi.test:8080',
    api_key: 'key',
    machine_id: 'machine',
    password: 'secret',
  } as LapiServer;
  const analyzer = {
    id: 'smtp',
    name: 'SMTP',
    enabled: true,
    version: '1.0.0',
    schedule: { interval: '1h', lookback: '1h' },
    source: { ref: 'grafana', query: '{app="smtp"}', max_lines: 100 },
    extraction: { format: 'json', fields: { source_ip: 'ip', username: 'user' } },
    detection: { groupby: 'source_ip', distinct: 'username', threshold: 2, operator: '>=' },
    decision: { type: 'ban', duration: '1h', scope: 'ip', scenario: 'test/smtp', reason: 'test' },
    targets: ['all'],
  } as AnalyzerConfig;
  const config = {
    proxy: { listen_port: 8080, capi_url: 'https://api.crowdsec.net', timeout_ms: 5000 },
    lapi_servers: [lapi],
    storage: { type: 'sqlite', path: ':memory:', retention_days: 30 },
    analyzers: {
      enabled: true,
      whitelist: ['10.0.0.0/8'],
      sources: {
        grafana: {
          type: 'loki',
          grafana_url: 'http://grafana.test',
          token: 't',
          datasource_uid: 'u',
        },
      },
    },
  } as unknown as Config;

  const logger = createLogger({ level: 'silent' });
  let app: FastifyInstance;
  let logIps: string[];
  // Alert batches received by the mocked LAPI.
  let pushed: Array<
    Array<{ source: { value: string }; decisions: Array<{ scope: string; value: string }> }>
  >;

  beforeAll(async () => {
    vi.stubEnv('DASHBOARD_API_KEY', API_KEY);
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith('/api/ds/query')) {
          const lines = logIps.flatMap((ip) =>
            [1, 2, 3].map((n) => JSON.stringify({ ip, user: `${SECRET}${n}` }))
          );
          return Response.json({ results: { A: { frames: [{ data: { values: [[], [], lines] } }] } } });
        }
        if (url.endsWith('/v1/watchers/login')) {
          return Response.json({ token: 'jwt', expire: '2099-01-01T00:00:00Z' });
        }
        const alerts = JSON.parse(String(init?.body));
        pushed.push(alerts);
        return Response.json(alerts.map((_: unknown, i: number) => String(i)));
      })
    );
    await initializeDatabase(config, logger);

    // The schedulers are not started: the runs are triggered by hand.
    const engine = initializeAnalyzerEngine(config, logger, createAnalyzerStorage());
    (engine as unknown as { analyzers: AnalyzerConfig[] }).analyzers = [analyzer];

    app = Fastify({ logger: false });
    app.decorate('config', config);
    app.decorate('storage', {} as never);
    app.decorate('proxyLogger', logger);
    app.decorate('clientValidator', undefined);
    app.decorate('replicationService', undefined);
    await app.register(import('../src/proxy/routes/api.js'));
    await app.ready();
  });

  afterAll(async () => {
    await app?.close();
    await closeDatabase();
    clearTokenCache();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  beforeEach(() => {
    logIps = ['203.0.113.7'];
    pushed = [];
    const { db, schema } = getDatabaseContext();
    (db.delete(schema.analyzerResults) as unknown as { run(): void }).run();
    (db.delete(schema.analyzerRuns) as unknown as { run(): void }).run();
  });

  const call = (method: 'GET' | 'POST', url: string) =>
    app.inject({ method, url, headers: { 'X-API-Key': API_KEY } });

  it('never stores nor returns the raw distinct values', async () => {
    const run = await call('POST', '/api/analyzers/smtp/run');
    expect(run.statusCode).toBe(200);
    expect(run.json().result).toMatchObject({
      analyzerId: 'smtp',
      status: 'success',
      logsFetched: 3,
      decisionsPushed: 1,
      results: [{ groupValue: '203.0.113.7', distinctCount: 3, totalCount: 3 }],
      pushResults: [{ server: 'lapi-analyzers', success: true }],
    });

    const { db, schema } = getDatabaseContext();
    const rows = (
      db.select().from(schema.analyzerRuns) as unknown as { all(): Array<{ resultsJson: string }> }
    ).all();
    expect(rows).toHaveLength(1);
    expect(rows[0].resultsJson).toContain('203.0.113.7');
    expect(rows[0].resultsJson).not.toContain(SECRET);

    for (const url of ['/api/analyzers', '/api/analyzers/smtp', '/api/analyzers/smtp/runs']) {
      const res = await call('GET', url);
      expect(res.statusCode, url).toBe(200);
      expect(res.body, url).toContain('203.0.113.7');
      expect(res.body, url).not.toContain(SECRET);
    }
    expect(run.body).not.toContain(SECRET);
  });

  it('hides the distinct values of runs stored by older versions', async () => {
    const { db, schema } = getDatabaseContext();
    const insert = (resultsJson: string, startedAt: string) =>
      (
        db.insert(schema.analyzerRuns).values({
          analyzerId: 'smtp',
          startedAt,
          status: 'success',
          resultsJson,
        }) as unknown as { run(): void }
      ).run();
    const kept = {
      groupValue: '203.0.113.7',
      distinctCount: 1,
      totalCount: 4,
      firstSeen: '2026-01-01T00:00:00Z',
      lastSeen: '2026-01-01T01:00:00Z',
    };
    insert(JSON.stringify([{ ...kept, distinctValues: [`${SECRET}1`] }]), '2026-01-02T00:00:00Z');
    insert('{"not":"an array"}', '2026-01-01T00:00:00Z');

    const runs = await createAnalyzerStorage().getAnalyzerRuns('smtp');
    expect(runs.map((r) => r.results)).toEqual([[kept], []]);

    const res = await call('GET', '/api/analyzers/smtp/runs');
    expect(res.statusCode).toBe(200);
    expect(res.json().runs[0].results).toEqual([kept]);
  });

  it('pushes IPv4-mapped addresses as IPv4, and neither whitelisted nor invalid ones', async () => {
    logIps = ['unknown', '::ffff:10.0.0.5', '::ffff:a00:6', '::ffff:198.51.100.9', '203.0.113.7'];
    const run = await call('POST', '/api/analyzers/smtp/run');

    expect(pushed).toHaveLength(1);
    expect(pushed[0].map((a) => a.source.value)).toEqual(['198.51.100.9', '203.0.113.7']);
    expect(pushed[0].flatMap((a) => a.decisions.map((d) => d.value))).toEqual([
      '198.51.100.9',
      '203.0.113.7',
    ]);
    expect(run.json().result).toMatchObject({ alertsGenerated: 3, decisionsPushed: 2 });
  });

  it('sends nothing when no group value is valid', async () => {
    const warn = vi.fn();
    const log = { error: vi.fn(), warn, info: vi.fn(), debug: vi.fn() };
    const { alerts } = analyze(
      [{ raw: '', timestamp: '', fields: { source_ip: 'unknown', username: 'a' } }],
      { ...analyzer.detection, threshold: 1 }
    );
    const results = await pushDecisions(
      alerts,
      analyzer.decision,
      'smtp',
      '1.0.0',
      ['all'],
      [lapi],
      5000,
      log
    );
    expect(results).toEqual([]);
    expect(pushed).toEqual([]);
    expect(warn).toHaveBeenCalledWith(expect.objectContaining({ skipped: 1 }), expect.any(String));
  });
});
