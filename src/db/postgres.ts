/**
 * PostgreSQL database initialization and migrations.
 *
 * This module handles:
 * - Dynamic import of 'pg' (optional dependency)
 * - Connection pool setup
 * - Auto-creation of tables if user has CREATE permissions
 * - Graceful error handling with helpful messages
 */

import { drizzle } from 'drizzle-orm/node-postgres';
import type { PostgresConfig } from '../config/index.js';
import * as schema from './schema.postgres.js';
import type { BaseLogger } from 'pino';

// Re-export PostgreSQL schema
export { schema };

export type PostgresDb = ReturnType<typeof drizzle<typeof schema>>;

// Pool type from pg (we import dynamically)
type PgPool = import('pg').Pool;

let pool: PgPool | null = null;
let db: PostgresDb | null = null;

/** Longest wait for a lock during startup migrations */
const MIGRATION_LOCK_TIMEOUT_MS = 10_000;

/**
 * PostgreSQL error codes
 * @see https://www.postgresql.org/docs/current/errcodes-appendix.html
 */
const PG_ERROR_CODES = {
  INSUFFICIENT_PRIVILEGE: '42501',
  LOCK_NOT_AVAILABLE: '55P03',
  UNDEFINED_TABLE: '42P01',
  DUPLICATE_TABLE: '42P07',
};

function isPermissionError(err: unknown): boolean {
  return (err as { code?: string })?.code === PG_ERROR_CODES.INSUFFICIENT_PRIVILEGE;
}

/**
 * SQL DDL for creating PostgreSQL tables.
 * Uses CREATE TABLE IF NOT EXISTS for idempotent setup.
 */
const POSTGRES_MIGRATIONS = `
  -- Alerts table
  CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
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
    simulated BOOLEAN DEFAULT FALSE,
    remediation BOOLEAN DEFAULT FALSE,
    has_decisions BOOLEAN DEFAULT FALSE,
    replicated BOOLEAN DEFAULT FALSE,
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
    geo_latitude DOUBLE PRECISION,
    geo_longitude DOUBLE PRECISION,
    geo_timezone TEXT,
    geo_isp TEXT,
    geo_org TEXT,
    filtered BOOLEAN DEFAULT FALSE,
    filter_reasons TEXT,
    filter_rules TEXT,
    forwarded_to_capi BOOLEAN DEFAULT FALSE,
    forwarded_at TEXT,
    local_audit BOOLEAN DEFAULT FALSE,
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

  -- Decisions table
  CREATE TABLE IF NOT EXISTS decisions (
    id SERIAL PRIMARY KEY,
    alert_id INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
    uuid TEXT,
    origin TEXT,
    type TEXT NOT NULL,
    scope TEXT NOT NULL,
    value TEXT NOT NULL,
    duration TEXT,
    scenario TEXT,
    simulated BOOLEAN DEFAULT FALSE,
    until TEXT,
    created_at TEXT
  );

  CREATE INDEX IF NOT EXISTS idx_decision_alert ON decisions(alert_id);
  CREATE INDEX IF NOT EXISTS idx_decision_value ON decisions(value);
  CREATE INDEX IF NOT EXISTS idx_decision_type ON decisions(type);

  -- Events table
  CREATE TABLE IF NOT EXISTS events (
    id SERIAL PRIMARY KEY,
    alert_id INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
    timestamp TEXT,
    meta TEXT
  );

  CREATE INDEX IF NOT EXISTS idx_event_alert ON events(alert_id);

  -- Validated clients table
  CREATE TABLE IF NOT EXISTS validated_clients (
    id SERIAL PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    machine_id TEXT,
    validated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_accessed_at TEXT NOT NULL,
    access_count INTEGER DEFAULT 1
  );

  CREATE INDEX IF NOT EXISTS idx_vc_expires_at ON validated_clients(expires_at);

  -- Bouncer registry — quasi-static metadata per (lapi, bouncer, kind).
  CREATE TABLE IF NOT EXISTS bouncers (
    lapi_server_name TEXT NOT NULL,
    bouncer_name TEXT NOT NULL,
    component_kind TEXT NOT NULL,
    bouncer_type TEXT,
    os_name TEXT,
    os_version TEXT,
    version TEXT,
    first_seen_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    PRIMARY KEY (lapi_server_name, bouncer_name, component_kind)
  );

  -- Bouncer usage-metrics snapshots (GET /v1/usage-metrics). Hot counters in
  -- typed columns for fast time-series queries; raw items in metrics_json.
  -- Bouncer metadata (OS, version, type) is stored in the bouncers table
  -- and joined back at read time.
  CREATE TABLE IF NOT EXISTS bouncer_metrics (
    id SERIAL PRIMARY KEY,
    lapi_server_name TEXT NOT NULL,
    component_kind TEXT NOT NULL,
    bouncer_name TEXT NOT NULL,
    active_decisions INTEGER,
    processed_items INTEGER,
    dropped_items INTEGER,
    bytes_processed INTEGER,
    collected_at BIGINT NOT NULL,
    metrics_json TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_bouncer_metrics_server_collected
    ON bouncer_metrics(lapi_server_name, collected_at);
  CREATE INDEX IF NOT EXISTS idx_bouncer_metrics_bouncer_collected
    ON bouncer_metrics(bouncer_name, collected_at);
`;

/**
 * Initialize PostgreSQL database connection and run migrations.
 *
 * @param config - PostgreSQL connection configuration
 * @param logger - Logger instance for output
 * @param options - `lockTimeoutMs`: longest wait for a lock during migrations
 * @returns Drizzle database instance
 * @throws Error if pg module not installed, insufficient permissions, or a
 * migration could not get a lock in time
 */
export async function initializePostgres(
  config: PostgresConfig,
  logger: BaseLogger,
  { lockTimeoutMs = MIGRATION_LOCK_TIMEOUT_MS }: { lockTimeoutMs?: number } = {}
): Promise<PostgresDb> {
  // Validate required configuration fields
  const missingFields: string[] = [];
  if (!config.database) missingFields.push('POSTGRES_DATABASE');
  if (!config.user) missingFields.push('POSTGRES_USER');
  if (missingFields.length > 0) {
    throw new Error(
      `PostgreSQL configuration incomplete. Missing required fields: ${missingFields.join(', ')}`
    );
  }

  // Dynamically import pg (optional dependency)
  let pg: typeof import('pg');
  try {
    pg = await import('pg');
  } catch {
    throw new Error(
      'PostgreSQL support requires the "pg" package.\n' +
        'Install it with: npm install pg\n' +
        'Or use SQLite (default) by setting STORAGE_TYPE=sqlite'
    );
  }

  // Create connection pool
  pool = new pg.Pool({
    host: config.host,
    port: config.port,
    database: config.database,
    user: config.user,
    password: config.password,
    ssl: config.ssl ? { rejectUnauthorized: config.ssl_reject_unauthorized ?? true } : false,
    max: config.pool_size,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000,
  });

  // Test connection
  try {
    const client = await pool.connect();
    client.release();
    logger.debug('PostgreSQL connection test successful');
  } catch (err) {
    const error = err as Error;
    throw new Error(`Failed to connect to PostgreSQL: ${error.message}`, { cause: err });
  }

  // Run migrations (create tables if not exist)
  // They use a dedicated client so that lock_timeout applies to them only:
  // failing and restarting beats queueing behind a lock forever.
  const client = await pool.connect();
  try {
    await client.query(`SET lock_timeout = ${Math.trunc(lockTimeoutMs)}`);
    await client.query(POSTGRES_MIGRATIONS);
    logger.info('PostgreSQL tables initialized successfully');

    // Migration: Add replicated column to alerts if it doesn't exist
    await client.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_name = 'alerts' AND column_name = 'replicated'
        ) THEN
          ALTER TABLE alerts ADD COLUMN replicated BOOLEAN DEFAULT FALSE;
        END IF;
      END $$;
    `);

    // Migration: Add local_audit column to alerts if it doesn't exist.
    // Flags locally-recorded audit-only rows (unban + manual ban audit) so they
    // are excluded from stats and never forwarded to CAPI.
    await client.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_name = 'alerts' AND column_name = 'local_audit'
        ) THEN
          ALTER TABLE alerts ADD COLUMN local_audit BOOLEAN DEFAULT FALSE;
        END IF;
      END $$;
    `);

    // Migration: Add actor column to alerts if it doesn't exist.
    // Stores the human user identifier (email/name/sub) for audit trails on
    // manual bans and unban events. Idempotent: safe to run on every startup.
    await client.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_name = 'alerts' AND column_name = 'actor'
        ) THEN
          ALTER TABLE alerts ADD COLUMN actor TEXT;
        END IF;
      END $$;
    `);

    // Migration: Add filter_rules column (JSON array of the names of the
    // filter rules an alert matched). Older alerts keep NULL.
    await client.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_name = 'alerts' AND column_name = 'filter_rules'
        ) THEN
          ALTER TABLE alerts ADD COLUMN filter_rules TEXT;
        END IF;
      END $$;
    `);

    // Migration: audit columns of manual ban / unban rows (audit log page).
    await client.query(`
      ALTER TABLE alerts ADD COLUMN IF NOT EXISTS audit_server TEXT;
      ALTER TABLE alerts ADD COLUMN IF NOT EXISTS audit_type TEXT;
      ALTER TABLE alerts ADD COLUMN IF NOT EXISTS audit_duration TEXT;
    `);

    // Migration: purge validation cache rows written by older versions (they
    // may cover clients CAPI never authenticated, see the SQLite migration).
    // Adding the marker column happens once, so the purge does too.
    await client.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_name = 'validated_clients' AND column_name = 'authenticated'
        ) THEN
          DELETE FROM validated_clients;
          ALTER TABLE validated_clients ADD COLUMN authenticated BOOLEAN NOT NULL DEFAULT TRUE;
        END IF;
      END $$;
    `);

    await client.query(`CREATE INDEX IF NOT EXISTS idx_local_audit ON alerts(local_audit);`);

    // Migration: Add unique partial index on uuid (only for non-null values)
    // This prevents duplicate alerts and improves lookup performance
    await client.query(`
      CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_uuid
      ON alerts(uuid)
      WHERE uuid IS NOT NULL;
    `);

    // Migration: Deduplicate bouncer_metrics on the natural snapshot key,
    // then add the unique index. Pre-existing deployments (PR #37 upgrade
    // path) may contain duplicate rows from the previous parser, which
    // would make the unique index creation fail. Order matters: dedup MUST
    // run before index creation. The DELETE keeps the lowest id per group
    // as the canonical row. Both are skipped once the index exists: the
    // dedup scans the whole table.
    const { rowCount } = await client.query(`
      SELECT 1 FROM pg_index i
      JOIN pg_class c ON c.oid = i.indexrelid
      WHERE i.indrelid = 'bouncer_metrics'::regclass
        AND c.relname = 'bouncer_metrics_unique';
    `);
    if (!rowCount) {
      // With stale statistics (table seen as empty) the planner may choose a
      // nested loop, quadratic on a large table. SET LOCAL ends with this query.
      await client.query(`
        SET LOCAL enable_nestloop = off;
        DELETE FROM bouncer_metrics AS m
        USING (
          SELECT id, ROW_NUMBER() OVER (
            PARTITION BY lapi_server_name, bouncer_name, component_kind, collected_at
            ORDER BY id
          ) AS position
          FROM bouncer_metrics
        ) AS ranked
        WHERE m.id = ranked.id AND ranked.position > 1;
      `);
      await client.query(`
        CREATE UNIQUE INDEX IF NOT EXISTS bouncer_metrics_unique
        ON bouncer_metrics(lapi_server_name, bouncer_name, component_kind, collected_at);
      `);
    }
  } catch (err) {
    if (isPermissionError(err)) {
      logger.error(
        'PostgreSQL permission denied. The database user does not have CREATE TABLE rights.\n' +
          'Either grant CREATE permissions to the user, or create tables manually.\n' +
          'See: https://github.com/linagora/crowdsieve/blob/master/docs/postgresql-setup.md'
      );
      throw new Error('PostgreSQL initialization failed: insufficient permissions', { cause: err });
    }
    if ((err as { code?: string })?.code === PG_ERROR_CODES.LOCK_NOT_AVAILABLE) {
      throw new Error(
        `PostgreSQL initialization failed: a migration waited more than ${lockTimeoutMs} ms ` +
          'for a lock held by another session (see pg_stat_activity and pg_locks)',
        { cause: err }
      );
    }
    throw err;
  } finally {
    try {
      await client.query('RESET lock_timeout');
      client.release();
    } catch (err) {
      // Never hand a connection that may keep the timeout back to the pool
      client.release(err as Error);
    }
  }

  // Create Drizzle instance
  db = drizzle(pool, { schema });

  return db;
}

/**
 * Get the PostgreSQL database instance.
 * @throws Error if not initialized
 */
export function getPostgresDatabase(): PostgresDb {
  if (!db) {
    throw new Error('PostgreSQL database not initialized');
  }
  return db;
}

/**
 * Close the PostgreSQL connection pool.
 */
export async function closePostgres(): Promise<void> {
  if (pool) {
    await pool.end();
    pool = null;
    db = null;
  }
}
