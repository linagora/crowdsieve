import {
  eq,
  desc,
  and,
  or,
  gt,
  gte,
  lt,
  lte,
  like,
  inArray,
  sql,
  type AnyColumn,
  type SQL,
} from 'drizzle-orm';
import net from 'net';
import { cidrMatches, parseCidr, type ParsedCidr } from '../filters/cidr.js';
import type { Alert, Decision, Source } from '../models/alert.js';
import type { FilterEngineResult } from '../filters/types.js';
import { getDatabaseContext } from '../db/index.js';
import type { GeoIPInfo } from '../models/alert.js';
import { extractIpFromValue } from '../ipinfo/index.js';
import { CROWDSIEVE_VERSION } from '../auth/machineToken.js';

/** Escape character declared with `ESCAPE` by every LIKE using escapeLikePattern. */
const LIKE_ESCAPE = '\\';

/**
 * `column LIKE pattern ESCAPE '\'`. SQLite has no default escape character,
 * so without the clause the backslashes added by escapeLikePattern would be
 * matched literally. Bound as a parameter so the quoting is the same on
 * SQLite and PostgreSQL.
 */
function likeEscaped(column: AnyColumn, pattern: string): SQL {
  return sql`${column} LIKE ${pattern} ESCAPE ${LIKE_ESCAPE}`;
}

/**
 * Escape SQL LIKE wildcards to prevent injection.
 * Backslash must be escaped FIRST to avoid double-escaping.
 */
function escapeLikePattern(pattern: string): string {
  return pattern
    .replace(/\\/g, '\\\\') // Escape backslash first
    .replace(/[%_]/g, '\\$&'); // Then escape LIKE wildcards
}

/**
 * Maximum stored length of an actor identifier (matches MAX_ACTOR_LENGTH in
 * src/proxy/routes/api.ts). Kept here too so storage callers don't need to
 * cross the route boundary just to sanitize.
 */
const MAX_ACTOR_LENGTH = 256;

/**
 * Trim and truncate an actor value, returning null when the result is empty.
 * Centralizes the "store NULL instead of whitespace/empty" semantics used by
 * both `recordLocalAuditEvent` (unban / manual-ban audit) and the
 * `events[].meta` extraction path in storeAlerts.
 */
function sanitizeActor(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.length === 0) return null;
  return trimmed.slice(0, MAX_ACTOR_LENGTH);
}

/** Maximum stored length of an alert or decision `scenario`. */
export const MAX_SCENARIO_LENGTH = 256;

/**
 * Sanitise a `scenario` received through signals before storing it.
 *
 * Scenarios are not only hub names (`crowdsecurity/ssh-bf`,
 * `crowdsecurity/vpatch-CVE-2023-1234`): CrowdSec uses the free-text reason
 * of `cscli decisions add` (by default `manual 'ban' from 'localhost'`), so
 * spaces and quotes must stay. Only markup and control characters, which no
 * legitimate scenario carries, are removed, and the length is capped, as a
 * defence in depth for the dashboard views that display it. Non-string values
 * are stored as before. The batch forwarded to CAPI is left untouched.
 */
export function sanitizeScenario<T>(value: T): T | string {
  if (typeof value !== 'string') return value;
  // eslint-disable-next-line no-control-regex
  return value.replace(/[<>\u0000-\u001f\u007f]/g, '').slice(0, MAX_SCENARIO_LENGTH);
}

/**
 * Coercion of the fields of a received alert to the type of their column.
 *
 * The signals schema accepts any content, and SQLite stores a value of the
 * wrong type as it is: `GET /api/alerts` would then fail on it. Values of the
 * wrong type are left out (the raw payload is kept in `raw_json`).
 */
function textOrUndefined(value: unknown): string | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  // PostgreSQL refuses NUL in text columns.
  return typeof value === 'string' ? value.replaceAll('\0', '') : undefined;
}

/** Largest value of a PostgreSQL `integer` column. */
const MAX_INT4 = 2_147_483_647;

function intOrUndefined(value: unknown): number | undefined {
  return Number.isInteger(value) && Math.abs(value as number) <= MAX_INT4
    ? (value as number)
    : undefined;
}

function numberOrUndefined(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function booleanOrUndefined(value: unknown): boolean | undefined {
  return typeof value === 'boolean' ? value : undefined;
}

/** Hide badly typed values stored by versions that did not coerce them. */
function repairAlertRow(row: SelectAlert): SelectAlert {
  return {
    ...row,
    eventsCount: intOrUndefined(row.eventsCount) ?? null,
    capacity: intOrUndefined(row.capacity) ?? null,
    geoLatitude: numberOrUndefined(row.geoLatitude) ?? null,
    geoLongitude: numberOrUndefined(row.geoLongitude) ?? null,
  };
}

/** Same for the counters of a metrics row, where fractions were accepted. */
function repairMetricRow(row: BouncerMetric): BouncerMetric {
  const counter = (value: number | null) =>
    typeof value === 'number' && Number.isFinite(value) ? Math.round(value) : null;
  return {
    ...row,
    activeDecisions: counter(row.activeDecisions),
    processedItems: counter(row.processedItems),
    droppedItems: counter(row.droppedItems),
    bytesProcessed: counter(row.bytesProcessed),
  };
}

/**
 * Decisions stored per alert. The others are only kept in `raw_json`; they are
 * still forwarded and replicated.
 */
export const MAX_STORED_DECISIONS_PER_ALERT = 1000;

/** Metrics dated further ahead than this are removed by the daily cleanup. */
const FUTURE_TOLERANCE_MS = 60 * 60 * 1000;

/**
 * Whether a write failed because of the data of a row or of a conflict with
 * another transaction, rather than because the database is unavailable.
 */
function isRowError(err: unknown): boolean {
  // drizzle may wrap the driver's error
  const cause = (err as { cause?: unknown } | null)?.cause ?? err;
  const code = (cause as { code?: unknown } | null)?.code;
  if (typeof code !== 'string') return cause instanceof TypeError || cause instanceof RangeError;
  // PostgreSQL classes: data, constraint, transaction rollback, limit exceeded
  return /^(22|23|40|54)[0-9A-Z]{3}$|^SQLITE_(CONSTRAINT|MISMATCH|TOOBIG)/.test(code);
}

/** Rows per INSERT or ids per UPDATE, below the bind variable limits. */
const WRITE_CHUNK = 500;

/** Scenario string for unban audit rows recorded after a decision delete. */
export const UNBAN_AUDIT_SCENARIO = 'crowdsieve/unban';
/** Scenario string for manual ban audit rows recorded after a manual LAPI ban. */
export const MANUAL_BAN_AUDIT_SCENARIO = 'crowdsieve/manual-audit';
/** Scenario of the alert POST /api/decisions/ban sends to the LAPI. */
export const MANUAL_BAN_SCENARIO = 'crowdsieve/manual';

/**
 * How long after a manual ban its alert may come back through signals and
 * still be attributed to the operator who issued it.
 */
export const MANUAL_BAN_ACTOR_WINDOW_MS = 24 * 60 * 60 * 1000;

export interface AlertQuery {
  filtered?: boolean;
  forwardedToCapi?: boolean;
  scenario?: string;
  sourceCountry?: string;
  /**
   * A single address, matched exactly against `source_ip` or `source_value`,
   * or a CIDR range ("203.0.113.0/24", "2001:db8::/32"), which matches the
   * alerts whose source address or source range lies inside it (see
   * {@link alertSourceInRange}). Callers must validate it first: an invalid
   * CIDR throws.
   */
  sourceIp?: string;
  machineId?: string;
  /** Name of a filter rule the alert matched (see `filter_rules`). */
  rule?: string;
  since?: Date;
  until?: Date;
  limit?: number;
  offset?: number;
}

/**
 * Upper bound on the candidate rows a CIDR alert search examines. The SQL
 * prefilter keeps the candidates close to the actual matches for IPv4 ranges,
 * but an IPv6 range can only be prefiltered by address family, so the scan is
 * capped: past this many candidates, the search returns what it found.
 */
export const MAX_CIDR_SCAN_ROWS = 100_000;

/** Rows read per round trip while scanning the candidates of a CIDR search. */
const CIDR_SCAN_BATCH_SIZE = 1000;

/**
 * SQL LIKE pattern that every textual source of an alert inside `range` must
 * match (a prefilter, not an exact test).
 *
 * CrowdSec sends IPv4 addresses as canonical dotted quads, and the row test
 * (`parseCidr`) refuses leading-zero octets anyway, so the octets fixed by the
 * prefix give a literal text prefix: "203.0.113.0/24" -> "203.0.113.%". This
 * also holds for a stored range inside `range`, whose address shares those
 * octets. IPv6 has several textual forms for one address, so only the family
 * can be checked ("%:%"). The pattern only contains digits, dots, colons and
 * `%`, so it needs no escaping.
 */
export function cidrLikePattern(range: ParsedCidr): string {
  if (range.bits === 128) return '%:%';
  const fixedOctets = Math.floor(range.prefix / 8);
  if (fixedOctets === 0) return '%.%.%.%';
  const octets = [
    range.w0 >>> 24,
    (range.w0 >>> 16) & 0xff,
    (range.w0 >>> 8) & 0xff,
    range.w0 & 0xff,
  ];
  const head = octets.slice(0, fixedOctets).join('.');
  // A /32 still needs the trailing wildcard: a stored range "1.2.3.4/32"
  // lies inside it.
  return fixedOctets === 4 ? `${head}%` : `${head}.%`;
}

/** Whether an address or CIDR stored in an alert column lies inside `range`. */
function sourceValueInRange(range: ParsedCidr, value: string | null | undefined): boolean {
  if (!value) return false;
  let parsed: ParsedCidr;
  try {
    // A bare address parses as a host route (/32 or /128).
    parsed = parseCidr(value);
  } catch {
    return false;
  }
  // `parsed` holds its masked base address: it is inside `range` when that
  // base is and the stored range is not wider than the searched one.
  return parsed.prefix >= range.prefix && cidrMatches(range, parsed);
}

/**
 * Whether an alert belongs to a searched CIDR range: its `source_ip` or
 * `source_value` is an address inside the range, or its `source_range` /
 * `source_value` is a range equal to or inside it.
 */
export function alertSourceInRange(
  range: ParsedCidr,
  alert: {
    sourceIp?: string | null;
    sourceValue?: string | null;
    sourceRange?: string | null;
  }
): boolean {
  return (
    sourceValueInRange(range, alert.sourceIp) ||
    sourceValueInRange(range, alert.sourceValue) ||
    sourceValueInRange(range, alert.sourceRange)
  );
}

export interface AlertStats {
  total: number;
  filtered: number;
  forwarded: number;
  /**
   * Total requests dropped by all bouncers over the last 30 days, computed as
   * the sum of `dropped_items` across every `componentKind='remediation'`
   * snapshot in the window. CrowdSec emits `dropped` as a per-window counter
   * (one block per `WindowSizeSeconds`, value scoped to that window only), so
   * a straight sum is the correct aggregation — no delta or reset detection
   * needed.
   * Returns 0 when bouncer metrics are disabled or no data is available.
   */
  blockedRequests: number;
  /**
   * Top 10 scenarios by count, excluding locally-recorded audit rows
   * (unban + manual-ban audit). Used by the stats panel.
   */
  topScenarios: Array<{ scenario: string; count: number }>;
  /**
   * Distinct scenarios present in the alerts table since `since`, with their
   * row counts. Includes locally-recorded audit rows (`crowdsieve/unban`,
   * `crowdsieve/manual-audit`). Not capped — used to populate the scenario
   * filter dropdown so every scenario the user has interacted with is
   * selectable.
   */
  allScenarios: Array<{ scenario: string; count: number }>;
  topCountries: Array<{ country: string; count: number }>;
  /**
   * Distinct source countries (ISO code, GeoIP name when known, row count),
   * including locally-recorded audit rows like `allScenarios`. Used to
   * populate the country filter dropdown.
   */
  allCountries: Array<{ country: string; countryName: string | null; count: number }>;
  timeBounds: { min: string | null; max: string | null };
}

/**
 * Alerts matched by each filter rule, from the `filter_rules` column.
 * Local audit rows and alerts stored before the column existed count under no
 * rule; `total` and `filtered` exclude audit rows too.
 */
export interface FilterRuleStats {
  total: number;
  filtered: number;
  byRule: Array<{ name: string; count: number; lastMatchedAt: string | null }>;
}

export interface TimeDistributionStats {
  byDayOfWeek: Array<{ day: number; dayName: string; count: number }>;
  byHourOfDay: Array<{ hour: number; count: number }>;
  byCountry: Array<{ countryCode: string; countryName: string; count: number }>;
  byScenario: Array<{ scenario: string; count: number }>;
  dailyTrend: Array<{ date: string; count: number }>;
  totalAlerts: number;
  dateRange: { from: string | null; to: string | null };
}

export interface DecisionStats {
  totalDecisions: number;
  byDayOfWeek: Array<{ day: number; dayName: string; count: number }>;
  byHourOfDay: Array<{ hour: number; count: number }>;
  byDurationCategory: Array<{ category: string; count: number }>;
  topScenarios: Array<{ scenario: string; count: number }>;
  byCountry: Array<{ countryCode: string; countryName: string; count: number }>;
}

// Import schema types - use SQLite schema types as canonical (they're compatible)
import type {
  SelectAlert,
  SelectDecision,
  SelectBouncerMetric,
  InsertBouncerMetric,
} from '../db/schema.js';

// Public bouncer-metric shape: counters + collectedAt + the bouncer metadata
// joined back from the `bouncers` table. Storage hides the normalization from
// callers so route handlers and the dashboard see the same flat row as before.
export type BouncerMetric = SelectBouncerMetric & {
  bouncerType: string | null;
  osName: string | null;
  osVersion: string | null;
  version: string | null;
};

// Insert shape mirrors what parsers produce (flat row with metadata). The
// storage layer splits metadata into the `bouncers` upsert internally.
export type NewBouncerMetric = InsertBouncerMetric & {
  bouncerType?: string | null;
  osName?: string | null;
  osVersion?: string | null;
  version?: string | null;
};

export interface BouncerMetricsQuery {
  lapiServerName?: string;
  bouncerName?: string;
  /** Lower bound on collectedAt (unix ms, inclusive). */
  since?: number;
  /** Upper bound on collectedAt (unix ms, inclusive). */
  until?: number;
  limit?: number;
}

export interface BouncerNameRow {
  lapiServerName: string;
  bouncerName: string;
  bouncerType: string | null;
  /** Unix ms of the latest report over all component kinds. */
  lastSeenAt: number;
  /** Version / OS as reported by the most recently seen component that knows them. */
  version: string | null;
  osName: string | null;
  osVersion: string | null;
}

export interface StoreAlertsOptions {
  geoipLookup?: (ip: string) => GeoIPInfo | null;
  replicationEnabled?: boolean;
  /** Used to report ignored data (e.g. an unverifiable `actor` meta). */
  logger?: { warn: (obj: object, msg: string) => void };
}

/** An alert inserted by {@link AlertStorage.storeAlerts}, as stored. */
export interface StoredAlertSummary {
  /** Index of the alert in the batch. */
  index: number;
  id: number;
  /** Sanitised scenario (see {@link sanitizeScenario}). */
  scenario: string | null;
  /** source.ip, else source.value. */
  ip: string | null;
  /** GeoIP country code, else source.cn. */
  country: string | null;
  machineId: string | null;
  filtered: boolean;
}

export interface StoreAlertsResult {
  /** Indices of alerts that have replicable decisions (for marking as replicated after success) */
  replicableIndices: number[];
  /**
   * Alerts inserted by this call, in batch order. Skipped alerts (replicated
   * ones, duplicates) are not listed.
   */
  stored: StoredAlertSummary[];
}

export interface RecordUnbanEventInput {
  ip: string;
  scope: 'ip' | 'range';
  comment: string;
  server: string;
  decisionId: number;
  /**
   * Identifier of the human user who triggered the unban (e.g. email/name/sub
   * sourced from the dashboard OIDC session). Stored in the `actor` column for
   * audit trails. Truncated by the caller to <= 256 chars; null/undefined when
   * the request was unauthenticated.
   */
  actor?: string | null;
  geoipLookup?: (ip: string) => GeoIPInfo | null;
}

/**
 * Input for {@link AlertStorage.recordManualBanAuditEvent}, the local-audit
 * row that pairs with a manual ban issued via POST /api/decisions/ban.
 *
 * The audit row is inserted immediately after the LAPI ban call succeeds so
 * the timeline reflects the human action without waiting for the
 * LAPI -> signals roundtrip. It is not forwarded to CAPI and is excluded
 * from alert/decision statistics. Duplicate rows alongside the round-tripped
 * `crowdsieve/manual` alert are accepted intentionally.
 */
export interface RecordManualBanAuditEventInput {
  ip: string;
  scope: 'ip' | 'range';
  comment: string;
  server: string;
  /** Duration of the original ban (e.g. "4h"). Recorded in `raw_json`. */
  duration: string;
  /** Remediation type of the decision (`ban` when omitted). */
  type?: ManualBanType;
  /**
   * LAPI-returned decision id, when the LAPI response carried one. Recorded
   * in `raw_json` for forensic linking; omitted otherwise.
   */
  decisionId?: number;
  /** See {@link RecordUnbanEventInput.actor}. */
  actor?: string | null;
  geoipLookup?: (ip: string) => GeoIPInfo | null;
}

/** Remediation types a manual ban may apply. */
export type ManualBanType = 'ban' | 'captcha';

export interface AlertStorage {
  storeAlerts(
    alerts: Alert[],
    filterDetails: FilterEngineResult['filterDetails'],
    options?: StoreAlertsOptions
  ): Promise<StoreAlertsResult>;
  /**
   * Flag rows as forwarded to CAPI. Takes row ids (see
   * {@link StoreAlertsResult.stored}), never batch indices: batches from
   * concurrent requests interleave, so an index means nothing outside the
   * request that stored it.
   */
  markAlertsForwarded(alertIds: number[]): Promise<void>;
  /** Flag rows as replicated. Takes row ids, like {@link AlertStorage.markAlertsForwarded}. */
  markAlertsReplicated(alertIds: number[]): Promise<void>;
  recordUnbanEvent(input: RecordUnbanEventInput): Promise<number>;
  recordManualBanAuditEvent(input: RecordManualBanAuditEventInput): Promise<number>;
  queryAlerts(query: AlertQuery): Promise<SelectAlert[]>;
  getAlertById(id: number): Promise<SelectAlert | null>;
  /** All decisions stored for an alert, oldest first. */
  getAlertDecisions(alertId: number): Promise<SelectDecision[]>;
  hasAlertsNewerThan(timestamp: Date): Promise<boolean>;
  getStats(since?: Date): Promise<AlertStats>;
  getTimeDistributionStats(since?: Date): Promise<TimeDistributionStats>;
  getDecisionStats(since?: Date): Promise<DecisionStats>;
  getFilterRuleStats(since?: Date): Promise<FilterRuleStats>;
  cleanup(retentionDays: number): Promise<number>;
  saveBouncerMetrics(rows: NewBouncerMetric[]): Promise<void>;
  getBouncerMetrics(filters: BouncerMetricsQuery): Promise<BouncerMetric[]>;
  getBouncerNames(): Promise<BouncerNameRow[]>;
  cleanupBouncerMetrics(retentionDays: number): Promise<number>;
  // Audit log of manual bans and unbans (see ./audit.ts)
  queryAuditLog(query: AuditLogQuery): Promise<AuditLogPage>;
  getAuditActors(): Promise<string[]>;
}

// Import shared replication constants
import { REPLICATION_ORIGIN } from '../replication/index.js';
import { queryAuditLog, getAuditActors, type AuditLogQuery, type AuditLogPage } from './audit.js';

/** Decisions of a received alert: the field may be anything, as may its items. */
function decisionsOf(alert: Alert): Decision[] {
  if (!Array.isArray(alert.decisions)) return [];
  return alert.decisions.filter((d) => d !== null && typeof d === 'object');
}

function decisionOrigin(decision: Decision): string {
  return typeof decision.origin === 'string' ? decision.origin.toLowerCase() : '';
}

/**
 * Check if an alert has decisions from crowdsieve-replication origin
 * These alerts should not be stored (they are duplicates)
 */
function isReplicatedAlert(alert: Alert): boolean {
  const replicationOrigin = REPLICATION_ORIGIN.toLowerCase();
  return decisionsOf(alert).some((d) => decisionOrigin(d).includes(replicationOrigin));
}

/**
 * Check if an alert has decisions that will be replicated
 * (non-crowdsieve origin decisions)
 */
function hasReplicableDecisions(alert: Alert): boolean {
  const excludedOrigins = ['crowdsieve', 'crowdsieve-replication'];
  return decisionsOf(alert).some((d) => {
    const origin = decisionOrigin(d);
    return !excludedOrigins.some((excluded) => origin.includes(excluded));
  });
}

/**
 * Read the `actor` entry of an alert's `events[].meta`, as injected by
 * POST /api/decisions/ban into the alert it sends to the LAPI.
 */
function extractActorFromMeta(alert: Alert): string | null {
  if (!Array.isArray(alert.events)) return null;
  for (const ev of alert.events) {
    if (ev && Array.isArray(ev.meta)) {
      const found = ev.meta.find((m) => m && m.key === 'actor');
      if (found?.value !== undefined && found.value !== null) {
        const sanitized = sanitizeActor(String(found.value));
        if (sanitized) return sanitized;
      }
    }
  }
  return null;
}

/**
 * Decide whether an alert received through signals may be attributed to
 * `actor`.
 *
 * Signals are written by whoever can reach the proxy, so an `actor` meta
 * proves nothing by itself. It is only kept for the round-trip of a manual
 * ban this instance issued: a `crowdsieve/manual` alert for which a local
 * manual-ban audit row (written by POST /api/decisions/ban, never by the
 * signals path) exists with the same actor and target, recorded within
 * {@link MANUAL_BAN_ACTOR_WINDOW_MS}.
 */
async function isActorOfLocalManualBan(alert: Alert, actor: string): Promise<boolean> {
  if (alert.scenario !== MANUAL_BAN_SCENARIO) return false;

  const targets = new Set<string>();
  const addTarget = (value: unknown) => {
    if (typeof value === 'string' && value.trim().length > 0) targets.add(value.trim());
  };
  addTarget(alert.source?.value);
  addTarget(alert.source?.ip);
  addTarget(alert.source?.range);
  if (Array.isArray(alert.decisions)) {
    for (const decision of alert.decisions.slice(0, 50)) addTarget(decision?.value);
  }
  if (targets.size === 0) return false;

  const { db, schema, isPostgres } = getDatabaseContext();
  const since = new Date(Date.now() - MANUAL_BAN_ACTOR_WINDOW_MS).toISOString();
  const query = db
    .select({ id: schema.alerts.id })
    .from(schema.alerts)
    .where(
      and(
        eq(schema.alerts.localAudit, true),
        eq(schema.alerts.scenario, MANUAL_BAN_AUDIT_SCENARIO),
        eq(schema.alerts.actor, actor),
        inArray(schema.alerts.sourceValue, [...targets]),
        gte(schema.alerts.receivedAt, since)
      )
    )
    .limit(1);

  if (isPostgres) {
    return (await query).length > 0;
  }
  return (query as unknown as { get(): { id: number } | undefined }).get() !== undefined;
}

/**
 * JSON array of the distinct names of the rules an alert matched, or null when
 * it matched none (stored in `filter_rules`).
 */
function matchedRuleNames(matchedFilters: Array<{ filterName?: string }>): string | null {
  const names = new Set<string>();
  for (const f of matchedFilters) {
    if (typeof f.filterName === 'string') names.add(f.filterName);
  }
  return names.size > 0 ? JSON.stringify([...names]) : null;
}

/**
 * Internal shape used by {@link recordLocalAuditEvent} to encode either an
 * unban audit row (`crowdsieve/unban`) or a manual-ban audit row
 * (`crowdsieve/manual-audit`). Both share the same insert template; only
 * the scenario string and the optional `duration` differ.
 */
interface RecordLocalAuditEventInput {
  scenario: typeof UNBAN_AUDIT_SCENARIO | typeof MANUAL_BAN_AUDIT_SCENARIO;
  ip: string;
  scope: 'ip' | 'range';
  comment: string;
  server: string;
  /** Defined for unban audits; possibly defined for manual-ban audits. */
  decisionId?: number;
  /** Defined for manual-ban audits only. */
  duration?: string;
  /** Defined for manual-ban audits only. */
  type?: ManualBanType;
  actor?: string | null;
  geoipLookup?: (ip: string) => GeoIPInfo | null;
}

/**
 * Insert a local-audit row in the alerts table. Shared implementation behind
 * `recordUnbanEvent` (kept for back-compat) and `recordManualBanAuditEvent`.
 *
 * Audit rows are pre-flagged with `filtered=true`, `forwardedToCapi=false`,
 * `localAudit=true`, `replicated=false`, `hasDecisions=false` so they are
 * excluded from stats and the (defunct) signal-forwarding path. The
 * distinguishing `scenario` is the only field that varies between the two
 * audit kinds; the JSON payload in `raw_json` carries the `kind`, server,
 * decision id (if any), duration (manual-ban only), comment, ip, scope and
 * actor for downstream consumers.
 */
async function recordLocalAuditEvent(input: RecordLocalAuditEventInput): Promise<number> {
  const { db, schema, isPostgres } = getDatabaseContext();
  const { scenario, ip, scope, comment, server, decisionId, duration, type, geoipLookup } = input;
  // Normalize actor: trim, truncate to MAX_ACTOR_LENGTH, and treat empty
  // / whitespace-only strings as NULL so audit logs never carry padding or
  // oversized values from upstream callers.
  const actor = sanitizeActor(input.actor);

  // GeoIP enrichment when IP is valid (mirror storeAlerts behavior)
  const ipToLookup = extractIpFromValue(ip);
  const geoip = net.isIP(ipToLookup) ? geoipLookup?.(ipToLookup) || null : null;

  const kind = scenario === UNBAN_AUDIT_SCENARIO ? 'unban' : 'manual-ban';

  const insertQuery = db
    .insert(schema.alerts)
    .values({
      scenario,
      scenarioVersion: CROWDSIEVE_VERSION,
      message: comment,
      simulated: false,
      remediation: false,
      hasDecisions: false,
      replicated: false,
      sourceScope: scope,
      sourceValue: ip,
      sourceIp: scope === 'ip' ? ip : undefined,
      sourceRange: scope === 'range' ? ip : undefined,
      geoCountryCode: geoip?.countryCode,
      geoCountryName: geoip?.countryName,
      geoCity: geoip?.city,
      geoRegion: geoip?.region,
      geoLatitude: geoip?.latitude,
      geoLongitude: geoip?.longitude,
      geoTimezone: geoip?.timezone,
      geoIsp: geoip?.isp,
      geoOrg: geoip?.org,
      // Defensive: mark as filtered so any future signal-forwarding logic that
      // operates on un-filtered alerts will skip these. recordLocalAuditEvent
      // does not go through the signals path, but this prevents accidental
      // forwarding.
      filtered: true,
      forwardedToCapi: false,
      localAudit: true,
      actor,
      auditServer: server,
      auditType: type ?? null,
      auditDuration: duration ?? null,
      rawJson: JSON.stringify({
        kind,
        server,
        decisionId: decisionId ?? null,
        duration: duration ?? null,
        type: type ?? null,
        comment,
        ip,
        scope,
        actor,
      }),
    } as typeof schema.alerts.$inferInsert)
    .returning({ id: schema.alerts.id });

  let result: { id: number } | undefined;
  if (isPostgres) {
    const rows = await insertQuery;
    result = rows[0];
  } else {
    result = (insertQuery as unknown as { get(): { id: number } | undefined }).get();
  }

  if (!result) {
    throw new Error(`Failed to record local audit event (${kind})`);
  }

  return result.id;
}

export function createStorage(): AlertStorage {
  return {
    async storeAlerts(alerts, filterDetails, options): Promise<StoreAlertsResult> {
      const { db, schema, isPostgres } = getDatabaseContext();
      const geoipLookup = options?.geoipLookup;
      const replicableIndices: number[] = [];
      const stored: StoredAlertSummary[] = [];

      // Reads first, so that all the writes fit in one short transaction.
      const pending: Array<{
        values: typeof schema.alerts.$inferInsert;
        summary: Omit<StoredAlertSummary, 'id'>;
        decisions: Array<Record<string, unknown>>;
      }> = [];
      const batchUuids = new Set<string>();

      for (let i = 0; i < alerts.length; i++) {
        const alert = alerts[i];
        const detail = filterDetails[i];

        // Skip alerts with crowdsieve-replication origin (duplicates from LAPI)
        if (isReplicatedAlert(alert)) {
          continue;
        }

        // Skip duplicate alerts based on UUID (prevents re-storing the same alert)
        const uuid = textOrUndefined(alert.uuid) || undefined;
        if (uuid) {
          if (batchUuids.has(uuid)) continue;
          batchUuids.add(uuid);

          const existingQuery = db
            .select({ id: schema.alerts.id })
            .from(schema.alerts)
            .where(eq(schema.alerts.uuid, uuid))
            .limit(1);

          const exists = isPostgres
            ? (await existingQuery).length > 0
            : (existingQuery as unknown as { get(): { id: number } | undefined }).get() !==
              undefined;

          if (exists) {
            continue;
          }
        }

        const source: Partial<Source> =
          alert.source && typeof alert.source === 'object' ? alert.source : {};

        // Validate IP before GeoIP lookup to avoid silent failures
        const rawIpValue = textOrUndefined(source.ip) || textOrUndefined(source.value) || '';
        const ipToLookup = extractIpFromValue(rawIpValue);
        const geoip = net.isIP(ipToLookup) ? geoipLookup?.(ipToLookup) || null : null;

        // Extract actor from event meta if propagated by the dashboard ban path.
        // The /api/decisions/ban handler injects { key: 'actor', value: <login> }
        // into the alert payload's events[].meta so the human identity survives
        // the LAPI -> signals roundtrip and lands in the alerts table. Anyone
        // can post signals, so the actor is only kept when it matches a manual
        // ban this instance recorded; otherwise the alert gets no actor.
        let actorFromMeta = extractActorFromMeta(alert);
        if (actorFromMeta !== null && !(await isActorOfLocalManualBan(alert, actorFromMeta))) {
          options?.logger?.warn(
            { scenario: alert.scenario, sourceValue: source.value },
            'Ignoring actor meta that matches no manual ban issued by this instance'
          );
          actorFromMeta = null;
        }

        // Track alerts with replicable decisions (to be marked as replicated after successful replication)
        if (hasReplicableDecisions(alert)) {
          replicableIndices.push(i);
        }

        const scenario = sanitizeScenario(textOrUndefined(alert.scenario) ?? '');
        const sourceCn = textOrUndefined(source.cn);
        const country = geoip?.countryCode || sourceCn;
        const machineId = textOrUndefined(alert.machine_id);

        const decisions = decisionsOf(alert);
        if (decisions.length > MAX_STORED_DECISIONS_PER_ALERT) {
          options?.logger?.warn(
            { scenario, decisions: decisions.length, max: MAX_STORED_DECISIONS_PER_ALERT },
            'Alert with too many decisions, only the first ones are stored'
          );
        }

        pending.push({
          values: {
            uuid,
            machineId,
            scenario,
            scenarioHash: textOrUndefined(alert.scenario_hash),
            scenarioVersion: textOrUndefined(alert.scenario_version),
            message: textOrUndefined(alert.message),
            eventsCount: intOrUndefined(alert.events_count),
            capacity: intOrUndefined(alert.capacity),
            leakspeed: textOrUndefined(alert.leakspeed),
            startAt: textOrUndefined(alert.start_at),
            stopAt: textOrUndefined(alert.stop_at),
            createdAt: textOrUndefined(alert.created_at),
            simulated: booleanOrUndefined(alert.simulated),
            remediation: booleanOrUndefined(alert.remediation),
            hasDecisions: decisions.length > 0,
            replicated: false, // Will be set to true after successful replication
            sourceScope: textOrUndefined(source.scope),
            sourceValue: textOrUndefined(source.value),
            sourceIp: textOrUndefined(source.ip),
            sourceRange: textOrUndefined(source.range),
            sourceAsNumber: textOrUndefined(source.as_number),
            sourceAsName: textOrUndefined(source.as_name),
            sourceCn,
            geoCountryCode: country,
            geoCountryName: geoip?.countryName,
            geoCity: geoip?.city,
            geoRegion: geoip?.region,
            geoLatitude: geoip?.latitude || numberOrUndefined(source.latitude),
            geoLongitude: geoip?.longitude || numberOrUndefined(source.longitude),
            geoTimezone: geoip?.timezone,
            geoIsp: geoip?.isp,
            geoOrg: geoip?.org,
            filtered: detail.filtered,
            filterReasons:
              detail.matchedFilters.length > 0
                ? JSON.stringify(detail.matchedFilters.map((f) => f.reason).filter(Boolean))
                : null,
            filterRules: matchedRuleNames(detail.matchedFilters),
            actor: actorFromMeta,
            rawJson: JSON.stringify(alert),
          },
          summary: {
            index: i,
            scenario,
            ip: rawIpValue || null,
            country: country || null,
            machineId: machineId ?? null,
            filtered: Boolean(detail.filtered),
          },
          decisions: decisions
            .slice(0, MAX_STORED_DECISIONS_PER_ALERT)
            .map((decision) => ({
              uuid: textOrUndefined(decision.uuid),
              origin: textOrUndefined(decision.origin),
              type: textOrUndefined(decision.type),
              scope: textOrUndefined(decision.scope),
              value: textOrUndefined(decision.value),
              duration: textOrUndefined(decision.duration),
              scenario: sanitizeScenario(textOrUndefined(decision.scenario)),
              simulated: booleanOrUndefined(decision.simulated),
              until: textOrUndefined(decision.until),
            }))
            // NOT NULL columns
            .filter((d) => d.type !== undefined && d.scope !== undefined && d.value !== undefined),
        });
      }

      if (pending.length === 0) return { replicableIndices, stored };

      // One transaction for the whole batch: a commit per row is slow, and
      // blocks the event loop on SQLite. An alert stored meanwhile by another
      // request (same uuid) returns no row and is skipped.
      const write = async (items: typeof pending): Promise<StoredAlertSummary[]> => {
        const written: StoredAlertSummary[] = [];
        const decisionRows: Array<Record<string, unknown>> = [];
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const insertAlert = (tx: any, item: (typeof pending)[number]) =>
          tx
            .insert(schema.alerts)
            .values(item.values)
            .onConflictDoNothing()
            .returning({ id: schema.alerts.id });
        const addWritten = (item: (typeof pending)[number], row: { id: number } | undefined) => {
          if (!row) return;
          written.push({ ...item.summary, id: row.id });
          for (const decision of item.decisions)
            decisionRows.push({ alertId: row.id, ...decision });
        };

        if (isPostgres) {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          await db.transaction(async (tx: any) => {
            for (const item of items) addWritten(item, (await insertAlert(tx, item))[0]);
            for (let i = 0; i < decisionRows.length; i += WRITE_CHUNK) {
              await tx.insert(schema.decisions).values(decisionRows.slice(i, i + WRITE_CHUNK));
            }
          });
        } else {
          // better-sqlite3 transactions are synchronous
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          db.transaction((tx: any) => {
            for (const item of items) addWritten(item, insertAlert(tx, item).get());
            for (let i = 0; i < decisionRows.length; i += WRITE_CHUNK) {
              tx.insert(schema.decisions)
                .values(decisionRows.slice(i, i + WRITE_CHUNK))
                .run();
            }
          });
        }
        return written;
      };

      // Same insertion order in every request: two batches holding the same
      // uuids in another order would deadlock on PostgreSQL.
      const uuidOf = (item: (typeof pending)[number]) => item.values.uuid ?? '';
      pending.sort((a, b) => (uuidOf(a) < uuidOf(b) ? -1 : uuidOf(a) > uuidOf(b) ? 1 : 0));

      try {
        stored.push(...(await write(pending)));
      } catch (err) {
        if (!isRowError(err)) throw err;
        // One alert must not lose the others: store them one by one.
        for (const item of pending) {
          try {
            stored.push(...(await write([item])));
          } catch (itemErr) {
            options?.logger?.warn(
              { err: itemErr, index: item.summary.index, scenario: item.summary.scenario },
              'Failed to store an alert, skipping it'
            );
            // Database gone meanwhile: the next ones would fail too.
            if (!isRowError(itemErr)) break;
          }
        }
      }
      stored.sort((a, b) => a.index - b.index);

      return { replicableIndices, stored };
    },

    async markAlertsForwarded(alertIds) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const now = new Date().toISOString();

      for (let i = 0; i < alertIds.length; i += WRITE_CHUNK) {
        const updateQuery = db
          .update(schema.alerts)
          .set({ forwardedToCapi: true, forwardedAt: now })
          .where(inArray(schema.alerts.id, alertIds.slice(i, i + WRITE_CHUNK)));

        if (isPostgres) {
          await updateQuery;
        } else {
          (updateQuery as unknown as { run(): void }).run();
        }
      }
    },

    async markAlertsReplicated(alertIds) {
      const { db, schema, isPostgres } = getDatabaseContext();

      for (let i = 0; i < alertIds.length; i += WRITE_CHUNK) {
        const updateQuery = db
          .update(schema.alerts)
          .set({ replicated: true })
          .where(inArray(schema.alerts.id, alertIds.slice(i, i + WRITE_CHUNK)));

        if (isPostgres) {
          await updateQuery;
        } else {
          (updateQuery as unknown as { run(): void }).run();
        }
      }
    },

    async recordUnbanEvent(input): Promise<number> {
      // Thin wrapper over the shared local-audit insert. Kept on the public
      // AlertStorage API for back-compat with PR #29 callers.
      return recordLocalAuditEvent({
        scenario: UNBAN_AUDIT_SCENARIO,
        ip: input.ip,
        scope: input.scope,
        comment: input.comment,
        server: input.server,
        decisionId: input.decisionId,
        actor: input.actor,
        geoipLookup: input.geoipLookup,
      });
    },

    async recordManualBanAuditEvent(input): Promise<number> {
      // Local-audit row mirroring a manual ban (POST /api/decisions/ban).
      // Inserted immediately after the LAPI ban succeeds so the dashboard
      // timeline shows who took the action without waiting for the
      // LAPI -> signals roundtrip. The duplicate row alongside the
      // round-tripped `crowdsieve/manual` alert is intentional; the audit
      // row is filtered out of stats and never forwarded to CAPI.
      return recordLocalAuditEvent({
        scenario: MANUAL_BAN_AUDIT_SCENARIO,
        ip: input.ip,
        scope: input.scope,
        comment: input.comment,
        server: input.server,
        decisionId: input.decisionId,
        duration: input.duration,
        type: input.type ?? 'ban',
        actor: input.actor,
        geoipLookup: input.geoipLookup,
      });
    },

    async queryAlerts(query) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const conditions = [];

      // Locally-recorded audit rows are stored with `filtered=true` so they can
      // never be forwarded, but they are operator actions rather than alerts
      // rejected by the filter rules. Keep them out of the filtered/forwarded
      // conditions, like the stats queries do.
      const notLocalAudit = sql`(${schema.alerts.localAudit} IS NULL OR ${schema.alerts.localAudit} = ${isPostgres ? sql`FALSE` : sql`0`})`;

      if (query.filtered !== undefined) {
        conditions.push(eq(schema.alerts.filtered, query.filtered), notLocalAudit);
      }
      if (query.forwardedToCapi !== undefined) {
        conditions.push(eq(schema.alerts.forwardedToCapi, query.forwardedToCapi), notLocalAudit);
      }
      if (query.scenario) {
        const escaped = escapeLikePattern(query.scenario);
        conditions.push(likeEscaped(schema.alerts.scenario, `%${escaped}%`));
      }
      if (query.sourceCountry) {
        conditions.push(eq(schema.alerts.geoCountryCode, query.sourceCountry));
      }
      // A CIDR cannot be matched by SQL text comparison: it is prefiltered in
      // SQL, then tested row by row below.
      const range = query.sourceIp?.includes('/') ? parseCidr(query.sourceIp) : null;
      if (query.sourceIp && !range) {
        // Search in both sourceIp and sourceValue (IP can be in either field)
        conditions.push(
          or(
            eq(schema.alerts.sourceIp, query.sourceIp),
            eq(schema.alerts.sourceValue, query.sourceIp)
          )
        );
      }
      if (query.machineId) {
        conditions.push(eq(schema.alerts.machineId, query.machineId));
      }
      if (query.rule) {
        // Exact element match in the JSON array (a LIKE would also match
        // names that contain the searched one).
        conditions.push(
          isPostgres
            ? sql`${schema.alerts.filterRules}::jsonb @> jsonb_build_array(${query.rule}::text)`
            : sql`EXISTS (SELECT 1 FROM json_each(${schema.alerts.filterRules}) WHERE value = ${query.rule})`
        );
      }
      if (query.since) {
        conditions.push(gte(schema.alerts.receivedAt, query.since.toISOString()));
      }
      if (query.until) {
        conditions.push(lte(schema.alerts.receivedAt, query.until.toISOString()));
      }

      const limit = query.limit || 100;
      const offset = query.offset || 0;

      // Same order everywhere, with the id as a tie-breaker so that pages
      // fetched with limit/offset neither overlap nor skip alerts received in
      // the same millisecond.
      const order = [desc(schema.alerts.receivedAt), desc(schema.alerts.id)];

      let pageIds: number[] | null = null;
      if (range) {
        const pattern = cidrLikePattern(range);
        conditions.push(
          or(
            like(schema.alerts.sourceIp, pattern),
            like(schema.alerts.sourceValue, pattern),
            like(schema.alerts.sourceRange, pattern)
          )
        );

        // Walk the candidates newest first with keyset pagination, keeping
        // the ids of the rows really inside the range, until the requested
        // page is covered. limit/offset then apply to the matching alerts,
        // not to the candidates.
        const wanted = offset + limit;
        const matchedIds: number[] = [];
        let scanned = 0;
        let cursor: { receivedAt: string; id: number } | null = null;
        while (matchedIds.length < wanted && scanned < MAX_CIDR_SCAN_ROWS) {
          const batchConditions = [...conditions];
          if (cursor) {
            batchConditions.push(
              or(
                lt(schema.alerts.receivedAt, cursor.receivedAt),
                and(
                  eq(schema.alerts.receivedAt, cursor.receivedAt),
                  lt(schema.alerts.id, cursor.id)
                )
              )
            );
          }
          const batchQuery = db
            .select({
              id: schema.alerts.id,
              receivedAt: schema.alerts.receivedAt,
              sourceIp: schema.alerts.sourceIp,
              sourceValue: schema.alerts.sourceValue,
              sourceRange: schema.alerts.sourceRange,
            })
            .from(schema.alerts)
            .where(and(...batchConditions))
            .orderBy(...order)
            .limit(Math.min(CIDR_SCAN_BATCH_SIZE, MAX_CIDR_SCAN_ROWS - scanned));

          type CandidateRow = {
            id: number;
            receivedAt: string;
            sourceIp: string | null;
            sourceValue: string | null;
            sourceRange: string | null;
          };
          const rows: CandidateRow[] = isPostgres
            ? await batchQuery
            : (batchQuery as unknown as { all(): CandidateRow[] }).all();

          for (const row of rows) {
            if (alertSourceInRange(range, row)) matchedIds.push(row.id);
          }
          scanned += rows.length;
          if (rows.length < CIDR_SCAN_BATCH_SIZE) break;
          const last = rows[rows.length - 1];
          cursor = { receivedAt: last.receivedAt, id: last.id };
        }

        pageIds = matchedIds.slice(offset, wanted);
        if (pageIds.length === 0) return [];
      }

      const baseQuery = db.select().from(schema.alerts);
      let finalQuery;
      if (pageIds) {
        finalQuery = baseQuery.where(inArray(schema.alerts.id, pageIds)).orderBy(...order);
      } else {
        const withConditions =
          conditions.length > 0 ? baseQuery.where(and(...conditions)) : baseQuery;
        finalQuery = withConditions
          .orderBy(...order)
          .limit(limit)
          .offset(offset);
      }

      if (isPostgres) {
        return (await finalQuery) as SelectAlert[];
      } else {
        return (finalQuery as unknown as { all(): SelectAlert[] }).all().map(repairAlertRow);
      }
    },

    async getAlertById(id) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const query = db.select().from(schema.alerts).where(eq(schema.alerts.id, id));

      if (isPostgres) {
        const rows = await query;
        return (rows[0] as SelectAlert) || null;
      } else {
        const result = (query as unknown as { get(): SelectAlert | undefined }).get();
        return result ? repairAlertRow(result) : null;
      }
    },

    async getAlertDecisions(alertId) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const query = db
        .select()
        .from(schema.decisions)
        .where(eq(schema.decisions.alertId, alertId))
        .orderBy(schema.decisions.id);

      if (isPostgres) {
        return (await query) as SelectDecision[];
      } else {
        return (query as unknown as { all(): SelectDecision[] }).all();
      }
    },

    async hasAlertsNewerThan(timestamp) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const query = db
        .select({ count: sql<number>`1` })
        .from(schema.alerts)
        .where(gt(schema.alerts.receivedAt, timestamp.toISOString()))
        .limit(1);

      if (isPostgres) {
        const rows = await query;
        return rows.length > 0;
      } else {
        const result = (query as unknown as { get(): { count: number } | undefined }).get();
        return result !== undefined;
      }
    },

    async getStats(since) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const sinceDate = since?.toISOString();
      const sinceCondition = sinceDate ? gte(schema.alerts.receivedAt, sinceDate) : undefined;
      // Exclude locally-recorded audit events (unban + manual-ban audit) from
      // all alert/decision statistics so the dashboard's stats reflect real
      // CrowdSec activity, not the audit rows we insert ourselves.
      const notLocalAudit = sql`(${schema.alerts.localAudit} IS NULL OR ${schema.alerts.localAudit} = ${isPostgres ? sql`FALSE` : sql`0`})`;

      // Use Drizzle's sql template with schema column references
      // This lets Drizzle handle the boolean representation for each database
      const filteredCondition = sql<number>`sum(case when ${schema.alerts.filtered} then 1 else 0 end)`;
      const forwardedCondition = sql<number>`sum(case when ${schema.alerts.forwardedToCapi} then 1 else 0 end)`;

      // Total counts and time bounds
      const totalQuery = db
        .select({
          total: sql<number>`count(*)`,
          filtered: filteredCondition,
          forwarded: forwardedCondition,
          minTime: sql<string | null>`min(${schema.alerts.receivedAt})`,
          maxTime: sql<string | null>`max(${schema.alerts.receivedAt})`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, notLocalAudit));

      let totalResult:
        | {
            total: number;
            filtered: number;
            forwarded: number;
            minTime: string | null;
            maxTime: string | null;
          }
        | undefined;

      if (isPostgres) {
        const rows = await totalQuery;
        totalResult = rows[0];
      } else {
        totalResult = (
          totalQuery as unknown as {
            get(): typeof totalResult;
          }
        ).get();
      }

      // Top scenarios
      const scenariosQuery = db
        .select({
          scenario: schema.alerts.scenario,
          count: sql<number>`count(*) as count`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, notLocalAudit))
        .groupBy(schema.alerts.scenario)
        .orderBy(sql`count desc`)
        .limit(10);

      let topScenarios: Array<{ scenario: string; count: number }>;
      if (isPostgres) {
        topScenarios = await scenariosQuery;
      } else {
        topScenarios = (
          scenariosQuery as unknown as { all(): Array<{ scenario: string; count: number }> }
        ).all();
      }

      // All distinct scenarios — populates the scenario filter dropdown.
      // Unlike `topScenarios`, this includes locally-recorded audit rows so
      // the user can filter on `crowdsieve/unban`, `crowdsieve/manual-audit`,
      // `crowdsieve/manual`, etc. Capped at 500 to keep the `/api/stats`
      // payload and aggregation cost bounded — far above any realistic
      // CrowdSec scenario cardinality.
      const allScenariosQuery = db
        .select({
          scenario: schema.alerts.scenario,
          count: sql<number>`count(*) as count`,
        })
        .from(schema.alerts)
        .where(sinceCondition)
        .groupBy(schema.alerts.scenario)
        .orderBy(sql`count desc`)
        .limit(500);

      let allScenarios: Array<{ scenario: string; count: number }>;
      if (isPostgres) {
        allScenarios = await allScenariosQuery;
      } else {
        allScenarios = (
          allScenariosQuery as unknown as { all(): Array<{ scenario: string; count: number }> }
        ).all();
      }

      // Top countries
      const countriesQuery = db
        .select({
          country: schema.alerts.geoCountryCode,
          count: sql<number>`count(*) as count`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, notLocalAudit, sql`geo_country_code is not null`))
        .groupBy(schema.alerts.geoCountryCode)
        .orderBy(sql`count desc`)
        .limit(10);

      let topCountries: Array<{ country: string | null; count: number }>;
      if (isPostgres) {
        topCountries = await countriesQuery;
      } else {
        topCountries = (
          countriesQuery as unknown as { all(): Array<{ country: string | null; count: number }> }
        ).all();
      }

      // All distinct source countries — populates the country filter
      // dropdown. Like `allScenarios`, audit rows are included, so the counts
      // match what the alert list returns for each country. One row per code;
      // the name comes from GeoIP and is the same for every row of a code.
      // Capped well above the number of ISO 3166 codes.
      const allCountriesQuery = db
        .select({
          country: schema.alerts.geoCountryCode,
          countryName: sql<string | null>`max(${schema.alerts.geoCountryName})`,
          count: sql<number>`count(*) as count`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, sql`${schema.alerts.geoCountryCode} is not null`))
        .groupBy(schema.alerts.geoCountryCode)
        .orderBy(sql`count desc`)
        .limit(300);

      type CountryRow = { country: string | null; countryName: string | null; count: number };
      const allCountries: CountryRow[] = isPostgres
        ? await allCountriesQuery
        : (allCountriesQuery as unknown as { all(): CountryRow[] }).all();

      // Blocked requests: straight sum of `dropped_items` across every
      // remediation snapshot in the retention window. CrowdSec's
      // `usage-metrics` payload reports `dropped`/`processed`/`bytes` as
      // **per-window counters** (one block per `WindowSizeSeconds`, value
      // scoped to that window only) — the parser already sums across blocks
      // before persisting, so each row holds a per-window total. Aggregating
      // them is therefore a plain SUM; no delta-with-reset windowing.
      //
      // The `metrics_json != '[]'` guard skips pre-existing phantom rows
      // produced by older parser code that emitted an empty-items snapshot
      // for freshly-registered bouncers.
      //
      // NOTE: the retention window is hardcoded to 30 days here; it will be
      // wired to config.bouncer_metrics.retention_days when storage gains
      // config access.
      const blockedRequestsCutoffMs = Date.now() - 30 * 86400 * 1000;
      const blockedRequestsQuery = sql<{ total: number }>`
        SELECT COALESCE(SUM(dropped_items), 0) AS total
        FROM bouncer_metrics
        WHERE component_kind = 'remediation'
          AND collected_at >= ${blockedRequestsCutoffMs}
          AND metrics_json != '[]'
      `;

      let blockedRequests = 0;
      try {
        if (isPostgres) {
          // drizzle-orm/node-postgres resolves db.execute() to a pg QueryResult
          // ({ rows: [...] }), NOT a bare array — reading [0] off the result
          // object yields undefined and silently pins blockedRequests to 0.
          // Stay agnostic in case a future driver returns the array directly.
          const res = await db.execute(blockedRequestsQuery);
          const rows = (
            Array.isArray(res) ? res : ((res as { rows?: Array<{ total: number }> })?.rows ?? [])
          ) as Array<{ total: number }>;
          blockedRequests = Number(rows[0]?.total) || 0;
        } else {
          const rows = (db as unknown as { all<T>(q: unknown): T[] }).all<{ total: number }>(
            blockedRequestsQuery
          );
          blockedRequests = Number(rows[0]?.total) || 0;
        }
      } catch {
        // bouncerMetrics table may not exist yet (pre-migration envs); fall back to 0
      }

      // PostgreSQL returns bigint as string, ensure we return numbers
      return {
        total: Number(totalResult?.total) || 0,
        filtered: Number(totalResult?.filtered) || 0,
        forwarded: Number(totalResult?.forwarded) || 0,
        blockedRequests,
        topScenarios: topScenarios.map((s) => ({
          scenario: s.scenario,
          count: Number(s.count),
        })),
        allScenarios: allScenarios.map((s) => ({
          scenario: s.scenario,
          count: Number(s.count),
        })),
        topCountries: topCountries.map((c) => ({
          country: c.country || 'Unknown',
          count: Number(c.count),
        })),
        allCountries: allCountries
          .filter((c) => c.country)
          .map((c) => ({
            country: c.country as string,
            countryName: c.countryName || null,
            count: Number(c.count),
          })),
        timeBounds: {
          min: totalResult?.minTime || null,
          max: totalResult?.maxTime || null,
        },
      };
    },

    async getTimeDistributionStats(since) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const sinceDate = since?.toISOString();
      const sinceCondition = sinceDate ? gte(schema.alerts.receivedAt, sinceDate) : undefined;
      // Exclude locally-recorded audit events from time-distribution stats.
      const notLocalAudit = sql`(${schema.alerts.localAudit} IS NULL OR ${schema.alerts.localAudit} = ${isPostgres ? sql`FALSE` : sql`0`})`;

      const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

      // Day of week extraction: SQLite strftime('%w') and PostgreSQL EXTRACT(DOW) both return 0-6 (Sunday=0)
      const dayOfWeekExpr = isPostgres
        ? sql<number>`EXTRACT(DOW FROM ${schema.alerts.receivedAt}::timestamp)`
        : sql<number>`CAST(strftime('%w', ${schema.alerts.receivedAt}) AS INTEGER)`;

      // Hour extraction
      const hourOfDayExpr = isPostgres
        ? sql<number>`EXTRACT(HOUR FROM ${schema.alerts.receivedAt}::timestamp)`
        : sql<number>`CAST(strftime('%H', ${schema.alerts.receivedAt}) AS INTEGER)`;

      // Date extraction for daily trend
      const dateExpr = isPostgres
        ? sql<string>`DATE(${schema.alerts.receivedAt}::timestamp)`
        : sql<string>`date(${schema.alerts.receivedAt})`;

      // Query: Alerts by day of week
      const dayOfWeekQuery = db
        .select({
          day: dayOfWeekExpr,
          count: sql<number>`count(*)`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, notLocalAudit))
        .groupBy(dayOfWeekExpr)
        .orderBy(dayOfWeekExpr);

      // Query: Alerts by hour of day
      const hourOfDayQuery = db
        .select({
          hour: hourOfDayExpr,
          count: sql<number>`count(*)`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, notLocalAudit))
        .groupBy(hourOfDayExpr)
        .orderBy(hourOfDayExpr);

      // Query: Alerts by country (with country name)
      const byCountryQuery = db
        .select({
          countryCode: schema.alerts.geoCountryCode,
          countryName: schema.alerts.geoCountryName,
          count: sql<number>`count(*) as count`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, notLocalAudit, sql`${schema.alerts.geoCountryCode} is not null`))
        .groupBy(schema.alerts.geoCountryCode, schema.alerts.geoCountryName)
        .orderBy(sql`count desc`)
        .limit(15);

      // Query: Alerts by scenario (top 10)
      const byScenarioQuery = db
        .select({
          scenario: schema.alerts.scenario,
          count: sql<number>`count(*) as count`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, notLocalAudit))
        .groupBy(schema.alerts.scenario)
        .orderBy(sql`count desc`)
        .limit(10);

      // Query: Daily trend
      const dailyTrendQuery = db
        .select({
          date: dateExpr,
          count: sql<number>`count(*)`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, notLocalAudit))
        .groupBy(dateExpr)
        .orderBy(dateExpr);

      // Query: Total count and date range
      const summaryQuery = db
        .select({
          total: sql<number>`count(*)`,
          minDate: sql<string | null>`min(${schema.alerts.receivedAt})`,
          maxDate: sql<string | null>`max(${schema.alerts.receivedAt})`,
        })
        .from(schema.alerts)
        .where(and(sinceCondition, notLocalAudit));

      // Execute queries
      let byDayOfWeek: Array<{ day: number; count: number }>;
      let byHourOfDay: Array<{ hour: number; count: number }>;
      let byCountry: Array<{
        countryCode: string | null;
        countryName: string | null;
        count: number;
      }>;
      let byScenario: Array<{ scenario: string; count: number }>;
      let dailyTrend: Array<{ date: string; count: number }>;
      let summary: { total: number; minDate: string | null; maxDate: string | null } | undefined;

      if (isPostgres) {
        [byDayOfWeek, byHourOfDay, byCountry, byScenario, dailyTrend, summary] = await Promise.all([
          dayOfWeekQuery as Promise<Array<{ day: number; count: number }>>,
          hourOfDayQuery as Promise<Array<{ hour: number; count: number }>>,
          byCountryQuery as Promise<
            Array<{
              countryCode: string | null;
              countryName: string | null;
              count: number;
            }>
          >,
          byScenarioQuery as Promise<Array<{ scenario: string; count: number }>>,
          dailyTrendQuery as Promise<Array<{ date: string; count: number }>>,
          summaryQuery.then(
            (rows: Array<{ total: number; minDate: string | null; maxDate: string | null }>) =>
              rows[0]
          ),
        ]);
      } else {
        byDayOfWeek = (
          dayOfWeekQuery as unknown as {
            all(): Array<{ day: number; count: number }>;
          }
        ).all();
        byHourOfDay = (
          hourOfDayQuery as unknown as {
            all(): Array<{ hour: number; count: number }>;
          }
        ).all();
        byCountry = (
          byCountryQuery as unknown as {
            all(): Array<{
              countryCode: string | null;
              countryName: string | null;
              count: number;
            }>;
          }
        ).all();
        byScenario = (
          byScenarioQuery as unknown as {
            all(): Array<{ scenario: string; count: number }>;
          }
        ).all();
        dailyTrend = (
          dailyTrendQuery as unknown as {
            all(): Array<{ date: string; count: number }>;
          }
        ).all();
        summary = (
          summaryQuery as unknown as {
            get(): typeof summary;
          }
        ).get();
      }

      return {
        byDayOfWeek: byDayOfWeek.map((d) => ({
          day: Number(d.day),
          dayName: DAY_NAMES[Number(d.day)] || 'Unknown',
          count: Number(d.count),
        })),
        byHourOfDay: byHourOfDay.map((h) => ({
          hour: Number(h.hour),
          count: Number(h.count),
        })),
        byCountry: byCountry.map((c) => {
          const countryCode = c.countryCode || 'Unknown';
          const countryName = countryCode === 'Unknown' ? 'Unknown' : c.countryName || countryCode;
          return {
            countryCode,
            countryName,
            count: Number(c.count),
          };
        }),
        byScenario: byScenario.map((s) => ({
          scenario: s.scenario,
          count: Number(s.count),
        })),
        dailyTrend: dailyTrend.map((d) => ({
          date: d.date,
          count: Number(d.count),
        })),
        totalAlerts: Number(summary?.total) || 0,
        dateRange: {
          from: summary?.minDate || null,
          to: summary?.maxDate || null,
        },
      };
    },

    async getDecisionStats(since) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const sinceDate = since?.toISOString();

      // Join decisions with alerts to filter by date
      // We need to filter decisions based on their associated alert's receivedAt
      const sinceCondition = sinceDate ? gte(schema.alerts.receivedAt, sinceDate) : undefined;
      // Exclude locally-recorded audit events from decision statistics.
      const notLocalAudit = sql`(${schema.alerts.localAudit} IS NULL OR ${schema.alerts.localAudit} = ${isPostgres ? sql`FALSE` : sql`0`})`;

      // Query: Total decisions count
      const totalQuery = db
        .select({
          total: sql<number>`count(*)`,
        })
        .from(schema.decisions)
        .innerJoin(schema.alerts, eq(schema.decisions.alertId, schema.alerts.id))
        .where(and(sinceCondition, notLocalAudit));

      const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

      // Day of week extraction for decisions (based on alert receivedAt)
      const dayOfWeekExpr = isPostgres
        ? sql<number>`EXTRACT(DOW FROM ${schema.alerts.receivedAt}::timestamp)`
        : sql<number>`CAST(strftime('%w', ${schema.alerts.receivedAt}) AS INTEGER)`;

      // Hour extraction for decisions
      const hourOfDayExpr = isPostgres
        ? sql<number>`EXTRACT(HOUR FROM ${schema.alerts.receivedAt}::timestamp)`
        : sql<number>`CAST(strftime('%H', ${schema.alerts.receivedAt}) AS INTEGER)`;

      // Query: Decisions by day of week
      const byDayOfWeekQuery = db
        .select({
          day: dayOfWeekExpr,
          count: sql<number>`count(*)`,
        })
        .from(schema.decisions)
        .innerJoin(schema.alerts, eq(schema.decisions.alertId, schema.alerts.id))
        .where(and(sinceCondition, notLocalAudit))
        .groupBy(dayOfWeekExpr)
        .orderBy(dayOfWeekExpr);

      // Query: Decisions by hour of day
      const byHourOfDayQuery = db
        .select({
          hour: hourOfDayExpr,
          count: sql<number>`count(*)`,
        })
        .from(schema.decisions)
        .innerJoin(schema.alerts, eq(schema.decisions.alertId, schema.alerts.id))
        .where(and(sinceCondition, notLocalAudit))
        .groupBy(hourOfDayExpr)
        .orderBy(hourOfDayExpr);

      // Query: Decisions by duration category
      // Categories: <1h, 1-24h, 1-7d, >7d
      // Duration is stored as string like "4h", "24h", "168h"
      const durationCategoryExpr = isPostgres
        ? sql<string>`CASE
            WHEN ${schema.decisions.duration} ~ '^[0-9]+s$' THEN '<1h'
            WHEN ${schema.decisions.duration} ~ '^[0-9]+m$' THEN '<1h'
            WHEN ${schema.decisions.duration} ~ '^[0-9]+h$' AND CAST(REGEXP_REPLACE(${schema.decisions.duration}, '[^0-9]', '', 'g') AS INTEGER) < 24 THEN '1-24h'
            WHEN ${schema.decisions.duration} ~ '^[0-9]+h$' AND CAST(REGEXP_REPLACE(${schema.decisions.duration}, '[^0-9]', '', 'g') AS INTEGER) < 168 THEN '1-7d'
            ELSE '>7d'
          END`
        : sql<string>`CASE
            WHEN ${schema.decisions.duration} LIKE '%s' THEN '<1h'
            WHEN ${schema.decisions.duration} LIKE '%m' THEN '<1h'
            WHEN ${schema.decisions.duration} LIKE '%h' AND CAST(REPLACE(${schema.decisions.duration}, 'h', '') AS INTEGER) < 24 THEN '1-24h'
            WHEN ${schema.decisions.duration} LIKE '%h' AND CAST(REPLACE(${schema.decisions.duration}, 'h', '') AS INTEGER) < 168 THEN '1-7d'
            ELSE '>7d'
          END`;

      // Filter out null durations to avoid incorrect categorization
      const byDurationQuery = db
        .select({
          category: durationCategoryExpr,
          count: sql<number>`count(*) as count`,
        })
        .from(schema.decisions)
        .innerJoin(schema.alerts, eq(schema.decisions.alertId, schema.alerts.id))
        .where(and(sinceCondition, notLocalAudit, sql`${schema.decisions.duration} is not null`))
        .groupBy(durationCategoryExpr)
        .orderBy(sql`count desc`);

      // Query: Top scenarios for decisions (keep full scenario path as-is)
      // Scenario already contains the full path like "crowdsecurity/http-bad-user-agent"
      const topScenariosQuery = db
        .select({
          scenario: schema.decisions.scenario,
          count: sql<number>`count(*) as count`,
        })
        .from(schema.decisions)
        .innerJoin(schema.alerts, eq(schema.decisions.alertId, schema.alerts.id))
        .where(and(sinceCondition, notLocalAudit, sql`${schema.decisions.scenario} is not null`))
        .groupBy(schema.decisions.scenario)
        .orderBy(sql`count desc`)
        .limit(10);

      // Query: Decisions by country (from associated alerts)
      // Filter out null country codes to avoid grouping decisions without geo data
      const byCountryQuery = db
        .select({
          countryCode: schema.alerts.geoCountryCode,
          countryName: schema.alerts.geoCountryName,
          count: sql<number>`count(*) as count`,
        })
        .from(schema.decisions)
        .innerJoin(schema.alerts, eq(schema.decisions.alertId, schema.alerts.id))
        .where(and(sinceCondition, notLocalAudit, sql`${schema.alerts.geoCountryCode} is not null`))
        .groupBy(schema.alerts.geoCountryCode, schema.alerts.geoCountryName)
        .orderBy(sql`count desc`)
        .limit(15);

      // Execute queries
      let total: { total: number } | undefined;
      let byDayOfWeek: Array<{ day: number; count: number }>;
      let byHourOfDay: Array<{ hour: number; count: number }>;
      let byDuration: Array<{ category: string; count: number }>;
      let topScenarios: Array<{ scenario: string | null; count: number }>;
      let byCountry: Array<{
        countryCode: string | null;
        countryName: string | null;
        count: number;
      }>;

      if (isPostgres) {
        [total, byDayOfWeek, byHourOfDay, byDuration, topScenarios, byCountry] = await Promise.all([
          totalQuery.then((rows: Array<{ total: number }>) => rows[0]),
          byDayOfWeekQuery as Promise<Array<{ day: number; count: number }>>,
          byHourOfDayQuery as Promise<Array<{ hour: number; count: number }>>,
          byDurationQuery as Promise<Array<{ category: string; count: number }>>,
          topScenariosQuery as Promise<Array<{ scenario: string | null; count: number }>>,
          byCountryQuery as Promise<
            Array<{ countryCode: string | null; countryName: string | null; count: number }>
          >,
        ]);
      } else {
        total = (totalQuery as unknown as { get(): { total: number } | undefined }).get();
        byDayOfWeek = (
          byDayOfWeekQuery as unknown as { all(): Array<{ day: number; count: number }> }
        ).all();
        byHourOfDay = (
          byHourOfDayQuery as unknown as { all(): Array<{ hour: number; count: number }> }
        ).all();
        byDuration = (
          byDurationQuery as unknown as { all(): Array<{ category: string; count: number }> }
        ).all();
        topScenarios = (
          topScenariosQuery as unknown as {
            all(): Array<{ scenario: string | null; count: number }>;
          }
        ).all();
        byCountry = (
          byCountryQuery as unknown as {
            all(): Array<{ countryCode: string | null; countryName: string | null; count: number }>;
          }
        ).all();
      }

      return {
        totalDecisions: Number(total?.total) || 0,
        byDayOfWeek: byDayOfWeek.map((d) => ({
          day: Number(d.day),
          dayName: DAY_NAMES[Number(d.day)] || 'Unknown',
          count: Number(d.count),
        })),
        byHourOfDay: byHourOfDay.map((h) => ({
          hour: Number(h.hour),
          count: Number(h.count),
        })),
        byDurationCategory: byDuration.map((d) => ({
          category: d.category,
          count: Number(d.count),
        })),
        topScenarios: topScenarios
          .filter((s) => s.scenario !== null)
          .map((s) => ({
            scenario: s.scenario!,
            count: Number(s.count),
          })),
        byCountry: byCountry.map((c) => ({
          countryCode: c.countryCode || 'Unknown',
          countryName: c.countryName || c.countryCode || 'Unknown',
          count: Number(c.count),
        })),
      };
    },

    async getFilterRuleStats(since) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const sinceDate = since?.toISOString();
      const notLocalAudit = sql`(${schema.alerts.localAudit} IS NULL OR ${schema.alerts.localAudit} = ${isPostgres ? sql`FALSE` : sql`0`})`;

      const totalQuery = db
        .select({
          total: sql<number>`count(*)`,
          filtered: sql<number>`sum(case when ${schema.alerts.filtered} then 1 else 0 end)`,
        })
        .from(schema.alerts)
        .where(
          and(sinceDate ? gte(schema.alerts.receivedAt, sinceDate) : undefined, notLocalAudit)
        );
      const totals = isPostgres
        ? (await totalQuery)[0]
        : (totalQuery as unknown as { get(): { total: number; filtered: number } }).get();

      // Count in SQL rather than in app code: one pass over the alerts of the
      // period, and the result has one row per rule name whatever the number
      // of alerts. Both databases expand the JSON array of `filter_rules`
      // into rows, with their own table function. NULL (alerts stored before
      // the column, audit rows) expands to no row. Every value is written by
      // storeAlerts with JSON.stringify, so it is always a valid array.
      const expanded = isPostgres
        ? sql`alerts a CROSS JOIN LATERAL jsonb_array_elements_text(a.filter_rules::jsonb) AS r(name)`
        : sql`alerts a, json_each(a.filter_rules) AS r`;
      const ruleName = isPostgres ? sql`r.name` : sql`r.value`;
      const byRuleQuery = sql`
        SELECT ${ruleName} AS name, count(*) AS count, max(a.received_at) AS last_matched_at
        FROM ${expanded}
        WHERE a.filter_rules IS NOT NULL
          AND (a.local_audit IS NULL OR a.local_audit = ${isPostgres ? sql`FALSE` : sql`0`})
          ${sinceDate ? sql`AND a.received_at >= ${sinceDate}` : sql``}
        GROUP BY ${ruleName}
        ORDER BY count DESC, name
        LIMIT 500
      `;

      type RuleRow = { name: string; count: number | string; last_matched_at: string | null };
      let rows: RuleRow[];
      if (isPostgres) {
        // node-postgres resolves db.execute() to a QueryResult ({ rows }).
        const res = await db.execute(byRuleQuery);
        rows = (Array.isArray(res) ? res : ((res as { rows?: RuleRow[] }).rows ?? [])) as RuleRow[];
      } else {
        rows = (db as unknown as { all<T>(q: unknown): T[] }).all<RuleRow>(byRuleQuery);
      }

      return {
        total: Number(totals?.total) || 0,
        filtered: Number(totals?.filtered) || 0,
        byRule: rows
          .filter((r) => typeof r.name === 'string')
          .map((r) => ({
            name: r.name,
            count: Number(r.count),
            lastMatchedAt: r.last_matched_at ?? null,
          })),
      };
    },

    async cleanup(retentionDays) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const cutoff = new Date();
      cutoff.setDate(cutoff.getDate() - retentionDays);

      const deleteQuery = db
        .delete(schema.alerts)
        .where(lte(schema.alerts.receivedAt, cutoff.toISOString()));

      if (isPostgres) {
        const result = await deleteQuery;
        // PostgreSQL returns { rowCount: number }
        return (result as unknown as { rowCount: number }).rowCount || 0;
      } else {
        const result = (deleteQuery as unknown as { run(): { changes: number } }).run();
        return result.changes;
      }
    },

    async saveBouncerMetrics(rows) {
      if (rows.length === 0) return;
      const { db, schema, isPostgres } = getDatabaseContext();
      const now = Date.now();

      // Step 1: upsert the `bouncers` registry. We collapse the input to the
      // latest (by collectedAt) row per (lapi, bouncer, kind) so each bouncer
      // is represented once. firstSeenAt uses the minimum collectedAt of the
      // batch — `onConflictDoUpdate` only updates when newer data arrives,
      // and `firstSeenAt` is preserved across conflicts via COALESCE.
      const bouncerByKey = new Map<
        string,
        {
          lapiServerName: string;
          bouncerName: string;
          componentKind: string;
          bouncerType: string | null;
          osName: string | null;
          osVersion: string | null;
          version: string | null;
          firstSeenAt: number;
          lastSeenAt: number;
        }
      >();
      for (const row of rows) {
        const key = `${row.lapiServerName}\x00${row.bouncerName}\x00${row.componentKind}`;
        const existing = bouncerByKey.get(key);
        // A bouncer cannot have been seen in the future (sender's clock skew).
        const collectedAt = Math.min(row.collectedAt, now);
        if (!existing) {
          bouncerByKey.set(key, {
            lapiServerName: row.lapiServerName,
            bouncerName: row.bouncerName,
            componentKind: row.componentKind,
            bouncerType: row.bouncerType ?? null,
            osName: row.osName ?? null,
            osVersion: row.osVersion ?? null,
            version: row.version ?? null,
            firstSeenAt: collectedAt,
            lastSeenAt: collectedAt,
          });
        } else {
          if (collectedAt < existing.firstSeenAt) existing.firstSeenAt = collectedAt;
          if (collectedAt >= existing.lastSeenAt) {
            existing.lastSeenAt = collectedAt;
            // Keep metadata from the latest snapshot in the batch.
            existing.bouncerType = row.bouncerType ?? existing.bouncerType;
            existing.osName = row.osName ?? existing.osName;
            existing.osVersion = row.osVersion ?? existing.osVersion;
            existing.version = row.version ?? existing.version;
          }
        }
      }
      const bouncerRows = Array.from(bouncerByKey.values());
      const BOUNCER_CHUNK = 500;
      for (let i = 0; i < bouncerRows.length; i += BOUNCER_CHUNK) {
        const slice = bouncerRows.slice(i, i + BOUNCER_CHUNK);
        const upsert = db
          .insert(schema.bouncers)
          .values(slice)
          .onConflictDoUpdate({
            target: [
              schema.bouncers.lapiServerName,
              schema.bouncers.bouncerName,
              schema.bouncers.componentKind,
            ],
            set: {
              // Preserve the existing firstSeenAt; only widen the lastSeenAt.
              bouncerType: sql`excluded.bouncer_type`,
              osName: sql`excluded.os_name`,
              osVersion: sql`excluded.os_version`,
              version: sql`excluded.version`,
              // Scalar two-arg max differs by dialect: SQLite spells it MAX(a, b),
              // PostgreSQL uses GREATEST(a, b) (its MAX() is aggregate-only).
              // A future value, stored by an older version, is replaced.
              lastSeenAt: isPostgres
                ? sql`CASE WHEN ${schema.bouncers.lastSeenAt} > ${now} THEN excluded.last_seen_at ELSE GREATEST(excluded.last_seen_at, ${schema.bouncers.lastSeenAt}) END`
                : sql`CASE WHEN ${schema.bouncers.lastSeenAt} > ${now} THEN excluded.last_seen_at ELSE MAX(excluded.last_seen_at, ${schema.bouncers.lastSeenAt}) END`,
            },
          });
        if (isPostgres) {
          await upsert;
        } else {
          (upsert as unknown as { run(): void }).run();
        }
      }

      // Step 2: insert the metrics rows themselves (without metadata fields).
      // Same (lapiServerName, bouncerName, componentKind, collectedAt) tuple
      // can be re-relayed by the LAPI when CrowdSec retries POST /v1/usage-metrics.
      // The unique index `bouncer_metrics_unique` enforces this; we ignore
      // conflicts on insert so retries don't double-count per-window counters.
      // Chunk inserts: SQLite caps bind variables at 32766 and Postgres at
      // 65535. With 9 columns per row a 500-row batch stays well below both.
      const METRICS_CHUNK = 500;
      for (let i = 0; i < rows.length; i += METRICS_CHUNK) {
        const slice = rows.slice(i, i + METRICS_CHUNK).map((r) => ({
          lapiServerName: r.lapiServerName,
          componentKind: r.componentKind,
          bouncerName: r.bouncerName,
          activeDecisions: r.activeDecisions ?? null,
          processedItems: r.processedItems ?? null,
          droppedItems: r.droppedItems ?? null,
          // int4 on PostgreSQL, where a larger value would fail the batch
          bytesProcessed:
            isPostgres && r.bytesProcessed != null
              ? Math.min(r.bytesProcessed, MAX_INT4)
              : (r.bytesProcessed ?? null),
          collectedAt: r.collectedAt,
          metricsJson: r.metricsJson,
        }));
        const insertQuery = db.insert(schema.bouncerMetrics).values(slice).onConflictDoNothing();
        if (isPostgres) {
          await insertQuery;
        } else {
          (insertQuery as unknown as { run(): void }).run();
        }
      }
    },

    async getBouncerMetrics(filters) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const conditions = [];

      if (filters.lapiServerName) {
        conditions.push(eq(schema.bouncerMetrics.lapiServerName, filters.lapiServerName));
      }
      if (filters.bouncerName) {
        conditions.push(eq(schema.bouncerMetrics.bouncerName, filters.bouncerName));
      }
      if (filters.since !== undefined) {
        conditions.push(gte(schema.bouncerMetrics.collectedAt, filters.since));
      }
      if (filters.until !== undefined) {
        conditions.push(lte(schema.bouncerMetrics.collectedAt, filters.until));
      }

      // Join `bouncers` to flatten metadata back into each row, preserving
      // the public BouncerMetric shape that callers (route handler, dashboard)
      // expect.
      const baseQuery = db
        .select({
          id: schema.bouncerMetrics.id,
          lapiServerName: schema.bouncerMetrics.lapiServerName,
          componentKind: schema.bouncerMetrics.componentKind,
          bouncerName: schema.bouncerMetrics.bouncerName,
          activeDecisions: schema.bouncerMetrics.activeDecisions,
          processedItems: schema.bouncerMetrics.processedItems,
          droppedItems: schema.bouncerMetrics.droppedItems,
          bytesProcessed: schema.bouncerMetrics.bytesProcessed,
          collectedAt: schema.bouncerMetrics.collectedAt,
          metricsJson: schema.bouncerMetrics.metricsJson,
          bouncerType: schema.bouncers.bouncerType,
          osName: schema.bouncers.osName,
          osVersion: schema.bouncers.osVersion,
          version: schema.bouncers.version,
        })
        .from(schema.bouncerMetrics)
        .leftJoin(
          schema.bouncers,
          and(
            eq(schema.bouncerMetrics.lapiServerName, schema.bouncers.lapiServerName),
            eq(schema.bouncerMetrics.bouncerName, schema.bouncers.bouncerName),
            eq(schema.bouncerMetrics.componentKind, schema.bouncers.componentKind)
          )
        );
      const withConditions =
        conditions.length > 0 ? baseQuery.where(and(...conditions)) : baseQuery;
      const finalQuery = withConditions
        .orderBy(desc(schema.bouncerMetrics.collectedAt))
        .limit(filters.limit ?? 1000);

      if (isPostgres) {
        return (await finalQuery) as BouncerMetric[];
      } else {
        return (finalQuery as unknown as { all(): BouncerMetric[] }).all().map(repairMetricRow);
      }
    },

    async getBouncerNames() {
      const { db, schema, isPostgres } = getDatabaseContext();
      // Read from the registry, deduped on (lapiServerName, bouncerName).
      // The registry's PK includes componentKind, so a bouncer that emits
      // both `remediation` and `log_processor` rows (common for hybrid
      // crowdsec agents) appears twice in the table. The dashboard expects
      // one row per bouncer, so the rows are folded here: lastSeenAt is the
      // latest of the kinds, bouncerType a deterministic non-null pick (max),
      // and version / OS come from the most recently seen row that has them.
      const query = db
        .select({
          lapiServerName: schema.bouncers.lapiServerName,
          bouncerName: schema.bouncers.bouncerName,
          bouncerType: schema.bouncers.bouncerType,
          osName: schema.bouncers.osName,
          osVersion: schema.bouncers.osVersion,
          version: schema.bouncers.version,
          lastSeenAt: schema.bouncers.lastSeenAt,
        })
        .from(schema.bouncers)
        .orderBy(schema.bouncers.lapiServerName, schema.bouncers.bouncerName);

      type Raw = {
        lapiServerName: string;
        bouncerName: string;
        bouncerType: string | null;
        osName: string | null;
        osVersion: string | null;
        version: string | null;
        lastSeenAt: number;
      };
      const raw: Raw[] = isPostgres
        ? ((await query) as Raw[])
        : (query as unknown as { all(): Raw[] }).all();

      // Most recently seen rows first so the first non-null wins.
      raw.sort((a, b) => Number(b.lastSeenAt) - Number(a.lastSeenAt));
      const folded = new Map<string, BouncerNameRow>();
      for (const r of raw) {
        const key = JSON.stringify([r.lapiServerName, r.bouncerName]);
        const cur = folded.get(key);
        if (!cur) {
          folded.set(key, {
            lapiServerName: r.lapiServerName,
            bouncerName: r.bouncerName,
            bouncerType: r.bouncerType,
            lastSeenAt: Number(r.lastSeenAt),
            version: r.version,
            osName: r.osName,
            osVersion: r.osVersion,
          });
          continue;
        }
        if (
          r.bouncerType !== null &&
          (cur.bouncerType === null || r.bouncerType > cur.bouncerType)
        ) {
          cur.bouncerType = r.bouncerType;
        }
        cur.version ??= r.version;
        if (cur.osName === null && r.osName !== null) {
          cur.osName = r.osName;
          cur.osVersion = r.osVersion;
        }
      }
      return Array.from(folded.values()).sort(
        (a, b) =>
          a.lapiServerName.localeCompare(b.lapiServerName) ||
          a.bouncerName.localeCompare(b.bouncerName)
      );
    },

    async cleanupBouncerMetrics(retentionDays) {
      const { db, schema, isPostgres } = getDatabaseContext();
      const now = Date.now();
      const cutoff = now - retentionDays * 24 * 60 * 60 * 1000;

      // Repair what older versions accepted: rows dated in the future, which
      // would never expire, and the bouncers they keep "reporting".
      const future = now + FUTURE_TOLERANCE_MS;
      const deleteQuery = db
        .delete(schema.bouncerMetrics)
        .where(
          or(
            lte(schema.bouncerMetrics.collectedAt, cutoff),
            gt(schema.bouncerMetrics.collectedAt, future)
          )
        );
      const repairQuery = db
        .update(schema.bouncers)
        .set({
          lastSeenAt: sql`COALESCE((SELECT MAX(m.collected_at) FROM bouncer_metrics m WHERE m.lapi_server_name = bouncers.lapi_server_name AND m.bouncer_name = bouncers.bouncer_name AND m.component_kind = bouncers.component_kind AND m.collected_at <= ${future}), ${cutoff})`,
        })
        .where(gt(schema.bouncers.lastSeenAt, future));
      if (isPostgres) {
        await repairQuery;
      } else {
        (repairQuery as unknown as { run(): void }).run();
      }

      if (isPostgres) {
        const result = await deleteQuery;
        return (result as unknown as { rowCount: number }).rowCount || 0;
      } else {
        const result = (deleteQuery as unknown as { run(): { changes: number } }).run();
        return result.changes;
      }
    },

    queryAuditLog,
    getAuditActors,
  };
}
