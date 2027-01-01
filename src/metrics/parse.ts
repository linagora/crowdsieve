/**
 * Pure parser turning a CrowdSec `/v1/usage-metrics` payload (the body of a
 * LAPI -> CAPI relay POST) into the per-bouncer rows we persist.
 *
 * The route in `src/proxy/routes/usage-metrics.ts` calls this synchronously
 * after authenticating the request — keeping the logic side-effect free so it
 * can be unit-tested without a Fastify instance.
 *
 * Each DetailedMetrics block in `component.metrics[]` produces ONE row keyed
 * by (lapi_server_name, bouncer_name, component_kind, collectedAt). The unique
 * index makes retransmitted blocks no-ops via ON CONFLICT DO NOTHING.
 */

import net from 'node:net';
import type { NewBouncerMetric } from '../storage/index.js';

export type ComponentKind = 'remediation' | 'log_processor';

export interface MetricsItem {
  name?: string;
  value?: number | string;
  unit?: string;
  labels?: Record<string, string | number | boolean | null | undefined>;
  timestamp?: number | string;
}

export interface MetricsBlock {
  /**
   * CrowdSec sometimes nests items under `metrics[].items[]` (current shape)
   * and sometimes emits a flat `metrics[]` array (older releases). We accept
   * both in {@link buildRowsFromPayload}.
   */
  items?: MetricsItem[];
  meta?: {
    utc_now_timestamp?: number;
    window_size_seconds?: number;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface MetricsComponent {
  name?: string;
  type?: string;
  os?: { name?: string; version?: string };
  version?: string;
  /** Either an array of items (legacy) or an array of blocks each containing items. */
  metrics?: MetricsItem[] | MetricsBlock[];
}

export interface UsageMetricsPayload {
  remediation_components?: MetricsComponent[];
  log_processors?: MetricsComponent[];
  [key: string]: unknown;
}

const HOT_COUNTER_NAMES = {
  active_decisions: 'activeDecisions',
  processed: 'processedItems',
  dropped: 'droppedItems',
  bytes: 'bytesProcessed',
} as const;

type HotCounterKey = (typeof HOT_COUNTER_NAMES)[keyof typeof HOT_COUNTER_NAMES];

/** How far ahead of our clock a block may be dated (clock skew of the sender). */
export const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

/** Largest value of the integer counter columns (PostgreSQL int4). */
const MAX_COUNTER = 2_147_483_647;

/** Rows kept from one payload; the rest is dropped (but still relayed). */
export const MAX_ROWS_PER_PAYLOAD = 100_000;

/** Maximum stored length of the bouncer name and metadata. */
const MAX_TEXT_LENGTH = 256;

/**
 * Convert a block's `meta.utc_now_timestamp` (Unix seconds) to the row's
 * `collectedAt` (Unix ms).
 *
 * Only a finite, positive value that is not in the future (beyond a small
 * clock skew) is accepted; fractions are rounded. Anything else falls back to the unique synthetic
 * stamp derived from the caller's fallback and the block index.
 */
function blockCollectedAt(
  meta: MetricsBlock['meta'],
  fallbackCollectedAt: number,
  blockIndex: number
): number {
  const raw = meta?.utc_now_timestamp;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    const ms = Math.round(raw * 1000);
    if (Number.isSafeInteger(ms) && ms > 0 && ms <= Date.now() + MAX_CLOCK_SKEW_MS) {
      return ms;
    }
  }
  return fallbackCollectedAt + blockIndex;
}

/**
 * Determine whether the `metrics` array uses the block form
 * (`Array<{ items?: [], meta?: {...} }>`) or the flat item form
 * (`Array<{ name, value, ... }>`).
 *
 * The block form is the modern CrowdSec shape; flat is legacy/test data.
 * An array is considered block form when at least one entry contains an
 * `items` array or a `meta` object (and none of the entries look purely like
 * flat items with a `name` string at the top level on entries that also lack
 * `items`/`meta`).
 *
 * Strategy: an entry is a block if it has `items` or `meta`; it is a flat
 * item if it has a top-level `name` string. We treat the array as block form
 * when ANY entry is identified as a block.
 */
function isBlockForm(metrics: MetricsComponent['metrics']): boolean {
  if (!Array.isArray(metrics)) return false;
  for (const entry of metrics) {
    if (!entry || typeof entry !== 'object') continue;
    const e = entry as Record<string, unknown>;
    if (Array.isArray(e['items']) || (e['meta'] !== undefined && typeof e['meta'] === 'object')) {
      return true;
    }
  }
  return false;
}

/**
 * Sum same-name metric items within a single block.
 *
 * CrowdSec emits one item per label combination (e.g. dropped{ipv4} + dropped{ipv6}).
 * We collapse them into a single total per counter name.
 *
 * Unit filtering for `dropped` and `processed`:
 *   CrowdSec firewall bouncers emit the same metric name under three different
 *   units — "byte" (bandwidth), "packet", and "request". The `dropped_items`
 *   and `processed_items` columns represent countable events, NOT bandwidth.
 *   Items with `unit === "byte"` are therefore excluded from those counters to
 *   prevent byte values (typically millions) from dwarfing packet/request counts
 *   by five orders of magnitude.
 *
 *   Items without a unit field are treated as countable (legacy/test data
 *   compatibility).
 *
 *   `active_decisions` (unit: "ip") and `bytes` are unaffected.
 *
 * Counters are never negative nor fractional: such items are ignored, and the
 * totals are capped to what the columns can hold.
 */
function sumItemsByName(items: MetricsItem[]): Record<HotCounterKey, number> {
  const counters: Record<HotCounterKey, number> = {
    activeDecisions: 0,
    processedItems: 0,
    droppedItems: 0,
    bytesProcessed: 0,
  };
  for (const item of items) {
    if (!item || typeof item.name !== 'string') continue;
    const target = HOT_COUNTER_NAMES[item.name as keyof typeof HOT_COUNTER_NAMES];
    if (!target) continue;
    // Skip byte-unit items for the "items" counters (dropped/processed).
    // Bytes are tracked separately in bytesProcessed; mixing them into the
    // item count inflates blocked-request stats by orders of magnitude.
    if (item.unit === 'byte' && (target === 'droppedItems' || target === 'processedItems')) {
      continue;
    }
    const value = typeof item.value === 'number' ? item.value : Number(item.value);
    if (Number.isSafeInteger(value) && value >= 0) {
      const max = target === 'bytesProcessed' ? Number.MAX_SAFE_INTEGER : MAX_COUNTER;
      counters[target] = Math.min(counters[target] + value, max);
    }
  }
  return counters;
}

/**
 * CrowdSec appends `@<source-ip>` to bouncer names registered without an
 * explicit name. The IP changes whenever the bouncer container restarts with
 * a fresh Docker IP, so the SAME logical bouncer ends up split across multiple
 * rows. We strip the trailing IPv4/IPv6 suffix so per-window counters
 * accumulate consistently across reboots.
 */
function canonicalizeBouncerName(name: string): string {
  // No regex here: the name is untrusted and may be long.
  const at = name.lastIndexOf('@');
  if (at === -1) return name;

  const captured = name.slice(at + 1);
  const address =
    captured.startsWith('[') && captured.endsWith(']') ? captured.slice(1, -1) : captured;
  // Only strip a suffix that really is an IP address, not any hex word.
  if (net.isIP(address) === 0) return name;

  const stripped = name.slice(0, at);
  // An IP-only name would otherwise become empty: keep the raw name.
  return stripped || name;
}

/** Keep only strings, of a bounded length, for the text metadata columns. */
function str(v: unknown): string | null {
  return typeof v === 'string' ? v.slice(0, MAX_TEXT_LENGTH) : null;
}

/** Metadata columns shared by every row emitted for a component. */
function metadataColumns(component: MetricsComponent): {
  bouncerType: string | null;
  osName: string | null;
  osVersion: string | null;
  version: string | null;
} {
  const os =
    component.os && typeof component.os === 'object'
      ? (component.os as { name?: unknown; version?: unknown })
      : undefined;
  return {
    bouncerType: str(component.type),
    osName: str(os?.name),
    osVersion: str(os?.version),
    version: str(component.version),
  };
}

/**
 * Build one row per DetailedMetrics block inside a component descriptor.
 *
 * Block form (modern): one row per `{ items, meta }` entry — each block is one
 *   snapshot in time. `collectedAt` comes from `meta.utc_now_timestamp` (ms).
 *   When the timestamp is absent, we synthesize a unique stamp by offsetting
 *   the fallback by the block's array index so all rows remain insertable.
 *
 * Flat form (legacy): treats the entire array as one implicit block → one row.
 *
 * Empty blocks (items.length === 0) are skipped — they represent freshly
 * registered bouncers that haven't pushed counters yet.
 */
function buildRowsForComponent(
  lapiServerName: string,
  component: MetricsComponent,
  kind: ComponentKind,
  fallbackCollectedAt: number,
  maxRows: number
): NewBouncerMetric[] {
  // The usage-metrics body schema is open: entries may be null or primitives.
  if (!component || typeof component !== 'object') return [];
  const rawName = typeof component.name === 'string' ? component.name.trim() : '';
  if (!rawName) return [];
  const bouncerName = canonicalizeBouncerName(rawName).slice(0, MAX_TEXT_LENGTH);

  // Build a "registration-only" row for components that emit no usable
  // metrics (e.g. LemonLDAP-NG / libwww-perl bouncers that query LAPI but
  // never push counters). Without this, the bouncer is invisible in the
  // dashboard even though it is registered. The metricsJson stays `'[]'`
  // so the homepage SUM (which filters on `metrics_json != '[]'`) ignores
  // these rows.
  const emptyRow = (): NewBouncerMetric => ({
    lapiServerName,
    componentKind: kind,
    bouncerName,
    ...metadataColumns(component),
    activeDecisions: 0,
    processedItems: 0,
    droppedItems: 0,
    bytesProcessed: 0,
    collectedAt: fallbackCollectedAt,
    metricsJson: '[]',
  });

  // Block form: one row per non-empty block. If no block carries items at
  // all, fall through to the registration-only row below.
  if (Array.isArray(component.metrics) && isBlockForm(component.metrics)) {
    const rows: NewBouncerMetric[] = [];
    let blockIndex = 0;
    for (const entry of component.metrics) {
      if (rows.length >= maxRows) break;
      if (!entry || typeof entry !== 'object') continue;
      const block = entry as MetricsBlock;
      const items: MetricsItem[] = Array.isArray(block.items) ? (block.items as MetricsItem[]) : [];
      if (items.length === 0) {
        blockIndex++;
        continue;
      }

      const counters = sumItemsByName(items);

      // Each block needs a UNIQUE collectedAt (the unique index requires it).
      // Prefer meta.utc_now_timestamp; otherwise synthesize a unique stamp by
      // offsetting the fallback by the block index to keep all rows insertable.
      const ts = blockCollectedAt(block.meta, fallbackCollectedAt, blockIndex);

      rows.push({
        lapiServerName,
        componentKind: kind,
        bouncerName,
        ...metadataColumns(component),
        activeDecisions: counters.activeDecisions,
        processedItems: counters.processedItems,
        droppedItems: counters.droppedItems,
        bytesProcessed: counters.bytesProcessed,
        collectedAt: ts,
        metricsJson: JSON.stringify(items),
      });
      blockIndex++;
    }
    return rows.length > 0 ? rows : [emptyRow()];
  }

  // Flat form (legacy/test): treat the whole array as one block → one row.
  const flatItems = Array.isArray(component.metrics) ? (component.metrics as MetricsItem[]) : [];
  if (flatItems.length === 0) return [emptyRow()];
  const counters = sumItemsByName(flatItems);
  return [
    {
      lapiServerName,
      componentKind: kind,
      bouncerName,
      ...metadataColumns(component),
      activeDecisions: counters.activeDecisions,
      processedItems: counters.processedItems,
      droppedItems: counters.droppedItems,
      bytesProcessed: counters.bytesProcessed,
      collectedAt: fallbackCollectedAt,
      metricsJson: JSON.stringify(flatItems),
    },
  ];
}

/**
 * Convert a CrowdSec usage-metrics payload into the per-bouncer rows expected
 * by {@link AlertStorage.saveBouncerMetrics}.
 *
 * Each DetailedMetrics block produces ONE row keyed by
 * (lapi_server_name, bouncer_name, component_kind, collectedAt). The unique
 * index makes retransmitted blocks no-ops via ON CONFLICT DO NOTHING.
 *
 * @param lapiServerName Identifier for the LAPI that relayed this payload.
 *   We use the JWT's `id` (machine_id) so the row carries the LAPI's identity
 *   even when no entry in `lapi_servers[]` matches.
 * @param payload Decoded JSON body; permissive shape — extra fields are kept
 *   verbatim in `metricsJson`.
 * @param collectedAt Unix ms timestamp used as fallback when a block carries
 *   no `meta.utc_now_timestamp`.
 */
export function buildRowsFromPayload(
  lapiServerName: string,
  payload: UsageMetricsPayload,
  collectedAt: number
): NewBouncerMetric[] {
  if (!payload || typeof payload !== 'object') return [];
  const rows: NewBouncerMetric[] = [];
  const remediation = Array.isArray(payload.remediation_components)
    ? payload.remediation_components
    : [];
  const logProcessors = Array.isArray(payload.log_processors) ? payload.log_processors : [];
  const components = [
    ...remediation.map((component) => ({ component, kind: 'remediation' as const })),
    ...logProcessors.map((component) => ({ component, kind: 'log_processor' as const })),
  ];
  for (const { component, kind } of components) {
    const remaining = MAX_ROWS_PER_PAYLOAD - rows.length;
    if (remaining <= 0) break;
    for (const row of buildRowsForComponent(
      lapiServerName,
      component,
      kind,
      collectedAt,
      remaining
    )) {
      rows.push(row);
    }
  }
  return rows;
}
