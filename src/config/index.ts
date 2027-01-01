import { z } from 'zod';
import { readFileSync, readdirSync, existsSync, statSync } from 'fs';
import { join } from 'path';
import { parse as parseYaml } from 'yaml';
import { DEFAULT_MAX_DECISION_DURATION, parseGoDuration } from '../replication/decisions.js';

/**
 * Interpolate environment variables in a string
 * Supports ${VAR_NAME} and ${VAR_NAME:-default} syntax
 */
function interpolateEnvVars(value: string): string {
  return value.replace(/\$\{([^}:]+)(?::-([^}]*))?\}/g, (_, varName, defaultValue) => {
    const envValue = process.env[varName];
    if (envValue !== undefined) {
      return envValue;
    }
    if (defaultValue !== undefined) {
      return defaultValue;
    }
    // Return empty string if no value and no default
    return '';
  });
}

/**
 * Recursively process an object and interpolate environment variables in string values
 */
function processEnvVars(obj: unknown): unknown {
  if (typeof obj === 'string') {
    return interpolateEnvVars(obj);
  }
  if (Array.isArray(obj)) {
    return obj.map(processEnvVars);
  }
  if (obj !== null && typeof obj === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(obj)) {
      result[key] = processEnvVars(value);
    }
    return result;
  }
  return obj;
}

// Filter rule schema
const BaseFilterSchema = z.object({
  name: z.string(),
  enabled: z.boolean().default(true),
  description: z.string().optional(),
});

// Expression filter schema
// Primitive value types
const PrimitiveValue = z.union([z.string(), z.number(), z.boolean(), z.null()]);

// Array of primitives or strings (for 'in', 'cidr', etc.)
const ValueArray = z.array(z.union([z.string(), z.number(), z.boolean()]));

// Field condition operators
const FieldOperator = z.enum([
  'eq', // equals
  'ne', // not equals
  'gt', // greater than
  'gte', // greater than or equal
  'lt', // less than
  'lte', // less than or equal
  'in', // value in array
  'not_in', // value not in array
  'contains', // string/array contains
  'not_contains', // string/array does not contain
  'starts_with', // string starts with
  'ends_with', // string ends with
  'empty', // array/string/null is empty
  'not_empty', // array/string is not empty
  'glob', // glob pattern match
  'regex', // regex pattern match
  'cidr', // IP in CIDR range(s)
]);

// Base condition for field operations
const FieldConditionSchema = z.object({
  field: z.string(),
  op: FieldOperator,
  value: z.union([PrimitiveValue, ValueArray]).optional(),
});

// Recursive expression type for logical operators
type ExpressionCondition =
  | z.infer<typeof FieldConditionSchema>
  | { op: 'and'; conditions: ExpressionCondition[] }
  | { op: 'or'; conditions: ExpressionCondition[] }
  | { op: 'not'; condition: ExpressionCondition };

// Recursive schema using z.lazy
const ExpressionConditionSchema: z.ZodType<ExpressionCondition> = z.lazy(() =>
  z.union([
    FieldConditionSchema,
    z.object({
      op: z.literal('and'),
      conditions: z.array(ExpressionConditionSchema).min(1),
    }),
    z.object({
      op: z.literal('or'),
      conditions: z.array(ExpressionConditionSchema).min(1),
    }),
    z.object({
      op: z.literal('not'),
      condition: ExpressionConditionSchema,
    }),
  ])
);

const FilterRuleSchema = BaseFilterSchema.extend({
  filter: ExpressionConditionSchema,
});

export type ExpressionConditionType = ExpressionCondition;
export type FilterRule = z.infer<typeof FilterRuleSchema>;
/** A filter rule with the name of the file it was loaded from, when known. */
export type LoadedFilterRule = FilterRule & { file?: string };

// LAPI server configuration
// - api_key: for bouncer (read-only) operations like querying decisions
// - machine_id + password: for machine (write) operations like posting alerts/bans
// - replicate_decisions: if true, replicate received decisions to this LAPI server
// - source_machine_ids: machine ids identifying signals sent by this LAPI: its online API
//   (CAPI) login, as found in the `id` claim of its JWT, and optionally its agents' ids.
//   The union of all source_machine_ids is the allowlist of senders whose decisions may be
//   replicated (matched against the CAPI-validated JWT only); they also exclude this server
//   from the targets of its own decisions (loop prevention).
const LapiServerSchema = z.object({
  name: z.string().min(1),
  url: z.string().url(),
  api_key: z.string().min(1), // Bouncer API key for reading decisions
  machine_id: z.string().min(1).optional(), // Machine ID for posting alerts
  password: z.string().min(1).optional(), // Machine password for posting alerts
  replicate_decisions: z.boolean().default(false), // Replicate decisions to this server
  source_machine_ids: z.array(z.string().min(1)).optional(), // Senders from this LAPI (replication allowlist + loop prevention)
});

export type LapiServer = z.infer<typeof LapiServerSchema>;

// PostgreSQL configuration schema
const PostgresConfigSchema = z.object({
  host: z.string().default('localhost'),
  port: z.number().default(5432),
  database: z.string().optional(),
  user: z.string().optional(),
  password: z.string().optional(),
  ssl: z.boolean().default(false),
  ssl_reject_unauthorized: z.boolean().default(true), // Set to false only for self-signed certs
  pool_size: z.number().default(10),
});

export type PostgresConfig = z.infer<typeof PostgresConfigSchema>;

// Notification targets (webhooks), see src/notifications/.
export const NOTIFICATION_EVENTS = [
  'alert',
  'manual_ban',
  'unban',
  'forwarding_error',
  'lapi_error',
] as const;

/** Target names appear in URLs (/api/notifications/<name>/test). */
const NOTIFICATION_TARGET_NAME_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;
/** RFC 9110 token, the characters allowed in an HTTP header name. */
const HTTP_HEADER_NAME_REGEX = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
/** Headers set by CrowdSieve or by the HTTP client, that the config cannot override. */
const RESERVED_NOTIFICATION_HEADERS = new Set([
  'content-length',
  'content-type',
  'host',
  'connection',
  'transfer-encoding',
]);

/** http(s) URL, without credentials (put secrets in `headers`). */
const HttpUrl = z
  .string()
  .url()
  .refine(
    (value) => {
      try {
        const url = new URL(value);
        return url.protocol === 'http:' || url.protocol === 'https:';
      } catch {
        return false;
      }
    },
    { message: 'must be an http:// or https:// URL' }
  );

const NotificationTargetSchema = z
  .object({
    name: z.string().regex(NOTIFICATION_TARGET_NAME_REGEX, {
      message: 'must be 1 to 64 letters, digits, "-" or "_"',
    }),
    type: z.enum(['webhook', 'slack']),
    url: HttpUrl.refine(
      (value) => {
        const url = new URL(value);
        return url.username === '' && url.password === '';
      },
      { message: 'must not contain credentials: use headers (e.g. Authorization) instead' }
    ),
    headers: z
      .record(
        z.string().regex(HTTP_HEADER_NAME_REGEX, { message: 'invalid HTTP header name' }),
        z.string().refine((value) => !/[\r\n\0]/.test(value), {
          message: 'header values must not contain line breaks',
        })
      )
      .refine(
        (headers) =>
          Object.keys(headers).every((h) => !RESERVED_NOTIFICATION_HEADERS.has(h.toLowerCase())),
        { message: `cannot set ${[...RESERVED_NOTIFICATION_HEADERS].join(', ')}` }
      )
      .default({}),
    events: z
      .array(z.enum(NOTIFICATION_EVENTS))
      .min(1)
      .transform((events) => [...new Set(events)]),
    match: z
      .object({
        // Substrings of the scenario (case-insensitive)
        scenarios: z.array(z.string().min(1)).default([]),
        // ISO 3166-1 alpha-2 country codes
        countries: z
          .array(z.string().regex(/^[A-Za-z]{2}$/, { message: 'must be a 2-letter country code' }))
          .default([])
          .transform((codes) => codes.map((c) => c.toUpperCase())),
        machines: z.array(z.string().min(1)).default([]),
        // forwarded: alerts that passed the filters; filtered: alerts the
        // filters held back; any: both.
        status: z.enum(['forwarded', 'filtered', 'any']).default('forwarded'),
      })
      .strict()
      .prefault({}),
    // Go duration ("5m", "1h30m", "0" to send every event on its own).
    min_interval: z
      .string()
      .refine((value) => (parseGoDuration(value) ?? -1) >= 0, {
        message: 'must be a Go duration such as "5m", "30s" or "1h"',
      })
      .default('5m'),
  })
  .strict();

const NotificationsSchema = z
  .object({
    // Public URL of the dashboard, used for the links of the messages.
    dashboard_url: HttpUrl.transform((value) => value.replace(/\/+$/, '')).optional(),
    targets: z
      .array(NotificationTargetSchema)
      .default([])
      .refine((targets) => new Set(targets.map((t) => t.name)).size === targets.length, {
        message: 'target names must be unique',
      }),
  })
  .strict();

export type NotificationEventType = (typeof NOTIFICATION_EVENTS)[number];
export type NotificationTarget = z.infer<typeof NotificationTargetSchema>;
export type NotificationsConfig = z.infer<typeof NotificationsSchema>;

const ConfigSchema = z.object({
  proxy: z.object({
    listen_port: z.number().default(8080),
    capi_url: z.string().url().default('https://api.crowdsec.net'),
    timeout_ms: z.number().default(30000),
    forward_enabled: z.boolean().default(true),
    // Limits of the LAPI-facing side; defaults in src/proxy/limits.ts.
    // Largest body forwarded to CAPI as is, in bytes
    max_passthrough_body_bytes: z.number().int().positive().optional(),
    // Largest usage-metrics body, in bytes after decompression
    max_usage_metrics_body_bytes: z.number().int().positive().optional(),
    // Requests per minute and client IP; 0 disables the limit
    lapi_rate_limit_max: z.number().int().nonnegative().optional(),
  }),
  lapi_servers: z.array(LapiServerSchema).default([]),
  storage: z.object({
    type: z.enum(['sqlite', 'postgres']).default('sqlite'),
    path: z.string().default('./data/crowdsieve.db'),
    retention_days: z.number().default(30),
    postgres: PostgresConfigSchema.optional(),
  }),
  logging: z
    .object({
      level: z.enum(['debug', 'info', 'warn', 'error']).default('info'),
      format: z.enum(['json', 'pretty']).default('json'),
    })
    .prefault({}),
  filters: z
    .object({
      mode: z.enum(['block', 'allow']).default('block'),
      rules: z.array(FilterRuleSchema).default([]),
    })
    .prefault({}),
  client_validation: z
    .object({
      enabled: z.boolean().default(false),
      cache_ttl_seconds: z.number().positive().default(604800),
      cache_ttl_error_seconds: z.number().positive().default(300),
      validation_timeout_ms: z.number().positive().default(5000),
      max_memory_entries: z.number().positive().default(1000),
      fail_closed: z.boolean().default(false),
    })
    .prefault({}),
  analyzers: z
    .object({
      enabled: z.boolean().default(false),
      config_dir: z.string().default('./config/analyzers.d'),
      default_interval: z.string().default('3h'),
      default_lookback: z.string().default('3h'),
      default_targets: z.union([z.literal('all'), z.array(z.string())]).default('all'),
      // Global whitelist: IPs and CIDR ranges to ignore in all analyzers
      whitelist: z.array(z.string()).default([]),
      sources: z
        .record(
          z.string(),
          z.object({
            type: z.literal('loki'),
            grafana_url: z.string(),
            token: z.string(),
            datasource_uid: z.string(),
          })
        )
        .default({}),
    })
    .prefault({}),
  // Limits applied to decisions replicated to lapi_servers[] with
  // replicate_decisions (see src/replication/decisions.ts).
  replication: z
    .object({
      // Longer decisions are replicated with this duration instead. Go
      // duration syntax (CrowdSec's), e.g. "168h" (7 days); no "d" unit.
      max_decision_duration: z
        .string()
        .refine((value) => (parseGoDuration(value) ?? 0) > 0, {
          message: 'must be a positive Go duration such as "168h" or "24h30m"',
        })
        .default(DEFAULT_MAX_DECISION_DURATION),
    })
    .prefault({}),
  // Bouncer metrics intercepted off the LAPI -> CAPI usage-metrics relay.
  // Always-on (the proxy hosts POST /v1/usage-metrics regardless); only the
  // retention sweep is configurable.
  bouncer_metrics: z
    .object({
      retention_days: z.number().int().positive().default(30),
    })
    .prefault({}),
  // Webhook notifications (alerts, manual bans/unbans, service failures).
  notifications: NotificationsSchema.prefault({}),
});

export type BouncerMetricsConfig = z.infer<typeof ConfigSchema.shape.bouncer_metrics>;

export type Config = z.infer<typeof ConfigSchema>;

export function loadConfig(configPath: string): Config {
  try {
    const content = readFileSync(configPath, 'utf-8');
    const parsed = parseYaml(content);
    // Interpolate environment variables in config values
    const processed = processEnvVars(parsed);
    return ConfigSchema.parse(processed);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      // Config file doesn't exist, use defaults
      return ConfigSchema.parse({});
    }
    throw error;
  }
}

interface IntegerEnvBounds {
  min?: number;
  max?: number;
}

const PORT_BOUNDS: IntegerEnvBounds = { min: 1, max: 65535 };
const POSITIVE_BOUNDS: IntegerEnvBounds = { min: 1 };
const NON_NEGATIVE_BOUNDS: IntegerEnvBounds = { min: 0 };

/**
 * Read an integer environment variable.
 *
 * Unlike a bare parseInt, this rejects empty, non-numeric and partially numeric
 * values ("abc", "30s", "1.5") instead of yielding NaN or silently truncating
 * them, and enforces explicit bounds.
 */
function readIntegerEnv(name: string, defaultValue: string, bounds: IntegerEnvBounds = {}): number {
  const raw = process.env[name] ?? defaultValue;

  if (!/^[+-]?\d+$/.test(raw)) {
    throw new Error(`Invalid ${name} value "${raw}": expected an integer`);
  }

  const value = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(value)) {
    throw new Error(`Invalid ${name} value "${raw}": expected a safe integer`);
  }

  if (bounds.min !== undefined && value < bounds.min) {
    throw new Error(`Invalid ${name} value "${raw}": must be at least ${bounds.min}`);
  }
  if (bounds.max !== undefined && value > bounds.max) {
    throw new Error(`Invalid ${name} value "${raw}": must be at most ${bounds.max}`);
  }

  return value;
}

/**
 * Like readIntegerEnv, as an object to spread: an unset variable gives no key,
 * so that it does not override the value of the configuration file.
 */
function optionalIntegerEnv<K extends string>(
  key: K,
  name: string,
  bounds: IntegerEnvBounds
): { [P in K]?: number } {
  if (process.env[name] === undefined) return {};
  return { [key]: readIntegerEnv(name, '', bounds) } as { [P in K]?: number };
}

export function loadConfigFromEnv(): Partial<Config> {
  // Build PostgreSQL config only if any POSTGRES_* env vars are set
  const hasPostgresConfig =
    process.env.POSTGRES_HOST ||
    process.env.POSTGRES_DATABASE ||
    process.env.POSTGRES_USER ||
    process.env.POSTGRES_PASSWORD;

  const postgresConfig = hasPostgresConfig
    ? {
        host: process.env.POSTGRES_HOST || 'localhost',
        port: readIntegerEnv('POSTGRES_PORT', '5432', PORT_BOUNDS),
        database: process.env.POSTGRES_DATABASE,
        user: process.env.POSTGRES_USER,
        password: process.env.POSTGRES_PASSWORD,
        ssl: process.env.POSTGRES_SSL === 'true',
        ssl_reject_unauthorized: process.env.POSTGRES_SSL_REJECT_UNAUTHORIZED !== 'false', // default true
        pool_size: readIntegerEnv('POSTGRES_POOL_SIZE', '10', POSITIVE_BOUNDS),
      }
    : undefined;

  return {
    proxy: {
      listen_port: readIntegerEnv('PROXY_PORT', '8080', PORT_BOUNDS),
      capi_url: process.env.CAPI_URL || 'https://api.crowdsec.net',
      timeout_ms: readIntegerEnv('PROXY_TIMEOUT_MS', '30000', POSITIVE_BOUNDS),
      forward_enabled: process.env.FORWARD_ENABLED !== 'false',
      ...optionalIntegerEnv(
        'max_passthrough_body_bytes',
        'PROXY_MAX_PASSTHROUGH_BODY_BYTES',
        POSITIVE_BOUNDS
      ),
      ...optionalIntegerEnv(
        'max_usage_metrics_body_bytes',
        'PROXY_MAX_USAGE_METRICS_BODY_BYTES',
        POSITIVE_BOUNDS
      ),
      ...optionalIntegerEnv('lapi_rate_limit_max', 'LAPI_RATE_LIMIT_MAX', NON_NEGATIVE_BOUNDS),
    },
    storage: {
      type: (process.env.STORAGE_TYPE as 'sqlite' | 'postgres') || 'sqlite',
      path: process.env.DATABASE_PATH || './data/crowdsieve.db',
      retention_days: readIntegerEnv('RETENTION_DAYS', '30', NON_NEGATIVE_BOUNDS),
      postgres: postgresConfig,
    },
    logging: {
      level: (process.env.LOG_LEVEL as Config['logging']['level']) || 'info',
      format: (process.env.LOG_FORMAT as Config['logging']['format']) || 'json',
    },
    client_validation: {
      enabled: process.env.CLIENT_VALIDATION_ENABLED === 'true',
      cache_ttl_seconds: readIntegerEnv('CLIENT_VALIDATION_CACHE_TTL', '604800', POSITIVE_BOUNDS),
      cache_ttl_error_seconds: readIntegerEnv(
        'CLIENT_VALIDATION_CACHE_TTL_ERROR',
        '300',
        POSITIVE_BOUNDS
      ),
      validation_timeout_ms: readIntegerEnv(
        'CLIENT_VALIDATION_TIMEOUT_MS',
        '5000',
        POSITIVE_BOUNDS
      ),
      max_memory_entries: readIntegerEnv(
        'CLIENT_VALIDATION_MAX_MEMORY_ENTRIES',
        '1000',
        POSITIVE_BOUNDS
      ),
      fail_closed: process.env.CLIENT_VALIDATION_FAIL_CLOSED === 'true',
    },
  };
}

export interface FilterLoadResult {
  filters: LoadedFilterRule[];
  errors: Array<{ file: string; error: string }>;
}

export function loadFiltersFromDirectory(dirPath: string): FilterLoadResult {
  const result: FilterLoadResult = { filters: [], errors: [] };

  if (!existsSync(dirPath)) {
    return result;
  }

  // Verify the path is a directory
  try {
    if (!statSync(dirPath).isDirectory()) {
      return result;
    }
  } catch {
    return result;
  }

  let files: string[];
  try {
    files = readdirSync(dirPath)
      .filter((f) => f.endsWith('.yaml') || f.endsWith('.yml'))
      .filter((f) => !f.startsWith('_') && !f.startsWith('.'))
      .sort();
  } catch (error) {
    result.errors.push({
      file: dirPath,
      error: error instanceof Error ? error.message : String(error),
    });
    return result;
  }

  for (const file of files) {
    try {
      const content = readFileSync(join(dirPath, file), 'utf-8');
      const parsed = parseYaml(content);
      const validated = FilterRuleSchema.parse(parsed);
      result.filters.push({ ...validated, file });
    } catch (error) {
      result.errors.push({
        file,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }

  return result;
}
