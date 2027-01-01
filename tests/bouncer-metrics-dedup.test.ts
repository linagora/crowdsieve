/**
 * The startup deduplication of bouncer_metrics runs only while the unique
 * index is missing (SQLite; see the PostgreSQL integration tests too).
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import pino from 'pino';
import { initializeDatabase, closeDatabase } from '../src/db/index.js';
import type { Config } from '../src/config/index.js';

const logger = pino({ level: 'silent' });
let tmpDir: string;

afterEach(async () => {
  vi.restoreAllMocks();
  await closeDatabase();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

async function createDatabase() {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'crowdsieve-dedup-'));
  const dbPath = path.join(tmpDir, 'test.db');
  const config = {
    storage: { type: 'sqlite', path: dbPath, retention_days: 30 },
  } as unknown as Config;
  const restart = async () => {
    await closeDatabase();
    await initializeDatabase(config, logger);
  };
  await restart();
  return { dbPath, restart };
}

describe('bouncer_metrics deduplication at startup', () => {
  it('removes duplicates, keeping the lowest id, when the unique index is missing', async () => {
    const { dbPath, restart } = await createDatabase();
    const raw = new Database(dbPath);
    raw.exec('DROP INDEX bouncer_metrics_unique');
    const insert = raw.prepare(
      `INSERT INTO bouncer_metrics
         (lapi_server_name, component_kind, bouncer_name, collected_at, metrics_json)
       VALUES ('srv', 'remediation', 'bouncer', ?, '[]')`
    );
    for (const collectedAt of [1, 2, 1, 1, 2, 3]) insert.run(collectedAt);

    await restart();

    expect(raw.prepare('SELECT id FROM bouncer_metrics ORDER BY id').pluck().all()).toEqual([
      1, 2, 6,
    ]);
    expect(() => insert.run(1)).toThrow(/UNIQUE/);
    raw.close();
  });

  it('does not run the deduplication when the unique index exists', async () => {
    const { restart } = await createDatabase();
    const exec = vi.spyOn(Database.prototype, 'exec');

    await restart();

    const statements = exec.mock.calls.map(([sql]) => sql).join('\n');
    expect(statements).toContain('CREATE TABLE');
    expect(statements).not.toContain('DELETE FROM bouncer_metrics');
  });
});
