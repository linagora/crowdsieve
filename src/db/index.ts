import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import * as sqliteSchema from './schema.js';
import * as postgresSchema from './schema.postgres.js';
import { setAdapter, getAdapter, type DatabaseAdapter, type DatabaseType } from './adapter.js';
// PostgreSQL module is loaded dynamically to avoid requiring 'pg' when using SQLite
import type { PostgresDb } from './postgres.js';
import type { Config } from '../config/index.js';
import type { BaseLogger } from 'pino';
import fs from 'fs';
import path from 'path';

// Type aliases for the two database types
type SQLiteDb = ReturnType<typeof drizzle<typeof sqliteSchema>>;
type AnyDb = SQLiteDb | PostgresDb;

// Global state
let db: AnyDb | null = null;
let sqlite: Database.Database | null = null;
let currentType: DatabaseType = 'sqlite';

/**
 * SQLite database adapter
 */
class SQLiteAdapter implements DatabaseAdapter {
  readonly type: DatabaseType = 'sqlite';

  async close(): Promise<void> {
    if (sqlite) {
      sqlite.close();
      sqlite = null;
      db = null;
    }
  }
}

/**
 * PostgreSQL database adapter
 */
class PostgresAdapter implements DatabaseAdapter {
  readonly type: DatabaseType = 'postgres';

  async close(): Promise<void> {
    // Dynamic import to avoid loading 'pg' when using SQLite
    const { closePostgres } = await import('./postgres.js');
    await closePostgres();
    db = null;
  }
}

/**
 * Initialize SQLite database
 */
function initializeSQLite(dbPath: string): SQLiteDb {
  // Ensure data directory exists with restrictive permissions
  const dataDir = path.dirname(dbPath);
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  }

  // Initialize SQLite with WAL mode
  sqlite = new Database(dbPath);
  sqlite.pragma('journal_mode = WAL');
  sqlite.pragma('foreign_keys = ON');
  sqlite.pragma('busy_timeout = 5000');

  // Set restrictive permissions on database file
  try {
    fs.chmodSync(dbPath, 0o600);
  } catch (err) {
    // On Windows, chmod may not be supported; ignore errors there.
    if (process.platform !== 'win32') {
      console.warn(
        'Warning: failed to set restrictive permissions (0600) on database file:',
        dbPath,
        err
      );
    }
  }

  // Create Drizzle instance
  const sqliteDb = drizzle(sqlite, { schema: sqliteSchema });

  // Run inline migrations (create tables if not exist)
  runSQLiteMigrations(sqlite);

  return sqliteDb;
}

/**
 * SQLite migrations (create tables if not exist)
 */
function runSQLiteMigrations(sqlite: Database.Database) {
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

    CREATE INDEX IF NOT EXISTS idx_scenario ON alerts(scenario);
    CREATE INDEX IF NOT EXISTS idx_source_ip ON alerts(source_ip);
    CREATE INDEX IF NOT EXISTS idx_received_at ON alerts(received_at);
    CREATE INDEX IF NOT EXISTS idx_country_code ON alerts(geo_country_code);
    CREATE INDEX IF NOT EXISTS idx_filtered ON alerts(filtered);
    CREATE INDEX IF NOT EXISTS idx_machine_id ON alerts(machine_id);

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

    CREATE INDEX IF NOT EXISTS idx_decision_alert ON decisions(alert_id);
    CREATE INDEX IF NOT EXISTS idx_decision_value ON decisions(value);
    CREATE INDEX IF NOT EXISTS idx_decision_type ON decisions(type);

    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
      timestamp TEXT,
      meta TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_event_alert ON events(alert_id);

    CREATE TABLE IF NOT EXISTS validated_clients (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token_hash TEXT NOT NULL UNIQUE,
      machine_id TEXT,
      validated_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      last_accessed_at TEXT NOT NULL,
      access_count INTEGER DEFAULT 1
    );

    -- Note: token_hash already has implicit index from UNIQUE constraint
    CREATE INDEX IF NOT EXISTS idx_vc_expires_at ON validated_clients(expires_at);

    -- Analyzer tables
    CREATE TABLE IF NOT EXISTS analyzer_runs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      analyzer_id TEXT NOT NULL,
      started_at TEXT NOT NULL,
      completed_at TEXT,
      status TEXT NOT NULL,
      logs_fetched INTEGER DEFAULT 0,
      alerts_generated INTEGER DEFAULT 0,
      decisions_pushed INTEGER DEFAULT 0,
      error_message TEXT,
      results_json TEXT,
      push_results_json TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_analyzer_runs_analyzer_id ON analyzer_runs(analyzer_id);
    CREATE INDEX IF NOT EXISTS idx_analyzer_runs_started_at ON analyzer_runs(started_at);

    CREATE TABLE IF NOT EXISTS analyzer_results (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      run_id INTEGER NOT NULL REFERENCES analyzer_runs(id) ON DELETE CASCADE,
      source_ip TEXT NOT NULL,
      distinct_count INTEGER NOT NULL,
      total_count INTEGER NOT NULL,
      first_seen TEXT,
      last_seen TEXT,
      decision_pushed INTEGER DEFAULT 0, -- boolean stored as INTEGER (0/1) in SQLite
      decision_id TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_analyzer_results_run_id ON analyzer_results(run_id);
    CREATE INDEX IF NOT EXISTS idx_analyzer_results_source_ip ON analyzer_results(source_ip);

    -- Bouncer registry — quasi-static metadata per (lapi, bouncer, kind).
    -- Updated via upsert on every usage-metrics push.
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

    -- Bouncer usage-metrics snapshots (GET /v1/usage-metrics). Hot counters in
    -- typed columns for fast time-series queries; raw items in metrics_json.
    -- Bouncer metadata (OS, version, type) is stored in the bouncers table
    -- and joined back at read time.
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
  `);

  // Migration: Add replicated column to alerts if it doesn't exist
  // SQLite doesn't support IF NOT EXISTS for ALTER TABLE, so we check first
  const tableInfo = sqlite.prepare('PRAGMA table_info(alerts)').all() as { name: string }[];
  const hasReplicatedColumn = tableInfo.some((col) => col.name === 'replicated');
  if (!hasReplicatedColumn) {
    sqlite.exec('ALTER TABLE alerts ADD COLUMN replicated INTEGER DEFAULT 0');
  }

  // Migration: Add local_audit column to alerts if it doesn't exist.
  // Flags locally-recorded audit-only rows (unban + manual ban audit) so they
  // are excluded from stats and never forwarded to CAPI.
  const hasLocalAudit = tableInfo.some((col) => col.name === 'local_audit');
  if (!hasLocalAudit) {
    sqlite.exec('ALTER TABLE alerts ADD COLUMN local_audit INTEGER DEFAULT 0');
  }

  // Migration: Add actor column to alerts if it doesn't exist.
  // Stores the human user identifier (email/name/sub) when known,
  // for audit trails on manual bans and unban events.
  const hasActorColumn = tableInfo.some((col) => col.name === 'actor');
  if (!hasActorColumn) {
    sqlite.exec('ALTER TABLE alerts ADD COLUMN actor TEXT');
  }

  // Migration: Add filter_rules column (JSON array of the names of the filter
  // rules an alert matched). Older alerts keep NULL and count under no rule.
  if (!tableInfo.some((col) => col.name === 'filter_rules')) {
    sqlite.exec('ALTER TABLE alerts ADD COLUMN filter_rules TEXT');
  }

  // Migration: audit columns of manual ban / unban rows (audit log page).
  for (const column of ['audit_server', 'audit_type', 'audit_duration']) {
    if (!tableInfo.some((col) => col.name === column)) {
      sqlite.exec(`ALTER TABLE alerts ADD COLUMN ${column} TEXT`);
    }
  }

  // Migration: purge validation cache rows written by older versions. Before
  // the fail-open fix they were persisted for clients CAPI had never
  // authenticated, and are now trusted as authenticated. Adding the marker
  // column happens exactly once, so the purge does too.
  const clientInfo = sqlite.prepare('PRAGMA table_info(validated_clients)').all() as {
    name: string;
  }[];
  if (!clientInfo.some((col) => col.name === 'authenticated')) {
    sqlite.exec(`
      DELETE FROM validated_clients;
      ALTER TABLE validated_clients ADD COLUMN authenticated INTEGER NOT NULL DEFAULT 1;
    `);
  }

  sqlite.exec('CREATE INDEX IF NOT EXISTS idx_local_audit ON alerts(local_audit)');

  // Migration: Add unique index on uuid (partial - only for non-null values)
  // This prevents duplicate alerts and improves lookup performance
  sqlite.exec(
    'CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_uuid ON alerts(uuid) WHERE uuid IS NOT NULL'
  );

  // Migration: Deduplicate bouncer_metrics on the natural snapshot key, then
  // add the unique index. Pre-existing deployments (PR #37 upgrade path) may
  // contain duplicate rows from the previous parser, which would make the
  // unique index creation fail. Order matters: dedup MUST run before index
  // creation. The DELETE keeps the lowest id per group as the canonical row.
  // Both are skipped once the index exists: the dedup scans the whole table.
  const hasUniqueIndex = sqlite
    .prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'bouncer_metrics_unique'")
    .get();
  if (!hasUniqueIndex) {
    sqlite.exec(`
      DELETE FROM bouncer_metrics
      WHERE id IN (
        SELECT id FROM (
          SELECT id, ROW_NUMBER() OVER (
            PARTITION BY lapi_server_name, bouncer_name, component_kind, collected_at
            ORDER BY id
          ) AS position
          FROM bouncer_metrics
        )
        WHERE position > 1
      );

      CREATE UNIQUE INDEX IF NOT EXISTS bouncer_metrics_unique
        ON bouncer_metrics(lapi_server_name, bouncer_name, component_kind, collected_at);
    `);
  }
}

/**
 * Initialize database based on configuration.
 *
 * @param config - Full application configuration
 * @param logger - Logger instance
 */
export async function initializeDatabase(config: Config, logger: BaseLogger): Promise<void> {
  const storageType = config.storage.type;
  currentType = storageType;

  if (storageType === 'postgres') {
    if (!config.storage.postgres) {
      throw new Error(
        'PostgreSQL configuration missing. Set POSTGRES_HOST, POSTGRES_DATABASE, etc.'
      );
    }
    // Dynamic import to avoid loading 'pg' when using SQLite
    const { initializePostgres } = await import('./postgres.js');
    db = await initializePostgres(config.storage.postgres, logger);
    setAdapter(new PostgresAdapter());
    logger.info('Database initialized: PostgreSQL');
  } else {
    db = initializeSQLite(config.storage.path);
    setAdapter(new SQLiteAdapter());
    logger.info({ path: config.storage.path }, 'Database initialized: SQLite');
  }
}

/**
 * Get the database instance.
 * Returns the Drizzle database instance for the current backend.
 */
export function getDatabase(): AnyDb {
  if (!db) {
    throw new Error('Database not initialized. Call initializeDatabase() first.');
  }
  return db;
}

/**
 * Get the current database type.
 */
export function getDatabaseType(): DatabaseType {
  return currentType;
}

/**
 * Get the schema for the current database type.
 */
export function getSchema() {
  return currentType === 'postgres' ? postgresSchema : sqliteSchema;
}

/**
 * Helper to get database instance, schema, and type check in one call.
 * Reduces boilerplate in storage/cache code that needs all three.
 * The db and schema are cast to `any` to work around TypeScript union type issues
 * between SQLite and PostgreSQL Drizzle instances.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function getDatabaseContext(): { db: any; schema: any; isPostgres: boolean } {
  return {
    db: getDatabase(),
    schema: getSchema(),
    isPostgres: currentType === 'postgres',
  };
}

/**
 * Close the database connection.
 */
export async function closeDatabase(): Promise<void> {
  try {
    const adapter = getAdapter();
    await adapter.close();
  } catch {
    // Adapter not initialized, nothing to close
  }
}

// Re-export schemas for backward compatibility
export { sqliteSchema as schema };
export { postgresSchema };
export { getAdapter, getDatabaseType as getAdapterType } from './adapter.js';
