/**
 * Limits of the LAPI-facing side of the proxy (everything outside `/api/`),
 * and the bounded body reader shared by the CAPI passthrough and the
 * usage-metrics route.
 */
import type { Readable } from 'node:stream';

/** Default of `proxy.max_passthrough_body_bytes`, same as the signals routes. */
export const DEFAULT_MAX_PASSTHROUGH_BODY_BYTES = 1024 * 1024;

/**
 * Default of `proxy.max_usage_metrics_body_bytes` (decompressed). After a CAPI
 * outage a LAPI relays its whole backlog at once: 46 MiB has been observed.
 */
export const DEFAULT_MAX_USAGE_METRICS_BODY_BYTES = 50 * 1024 * 1024;

/**
 * Default of `proxy.lapi_rate_limit_max`: requests per minute and client IP.
 * A busy LAPI sends a few requests every 10 s, so this leaves room for
 * hundreds of LAPIs behind one NAT or reverse proxy.
 */
export const DEFAULT_LAPI_RATE_LIMIT_MAX = 6000;
export const LAPI_RATE_LIMIT_WINDOW_MS = 60_000;

/** Passthrough bodies held in memory at once, in multiples of the body limit. */
export const PASSTHROUGH_CONCURRENT_BODIES = 64;
/** Same for usage-metrics bodies, which are much larger. */
export const USAGE_METRICS_CONCURRENT_BODIES = 2;

/** Error carrying the HTTP status to answer with. */
export class BodyLimitError extends Error {
  constructor(
    readonly statusCode: 413 | 503,
    message: string
  ) {
    super(message);
    this.name = 'BodyLimitError';
  }
}

/** Bytes held by one request, given back to the budget by `release()`. */
export interface BodyReservation {
  /** False when the budget is exhausted; the bytes are then not counted. */
  add(bytes: number): boolean;
  /** Idempotent. */
  release(): void;
}

/** Bound on the body bytes held in memory by all concurrent requests. */
export class BodyBudget {
  private used = 0;

  constructor(private readonly maxBytes: number) {}

  reserve(): BodyReservation {
    let held = 0;
    return {
      add: (bytes) => {
        if (this.used + bytes > this.maxBytes) return false;
        this.used += bytes;
        held += bytes;
        return true;
      },
      release: () => {
        this.used -= held;
        held = 0;
      },
    };
  }
}

/**
 * Read a request body into memory, stopping as soon as it exceeds `limit`
 * (413) or the shared budget (503). The stream is not destroyed, so that the
 * error can still be answered: the caller must close the connection.
 */
export async function readBoundedBody(
  stream: Readable,
  limit: number,
  reservation: BodyReservation
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stream.iterator({ destroyOnReturn: false })) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
    size += buffer.length;
    if (size > limit) throw new BodyLimitError(413, 'Payload too large');
    if (!reservation.add(buffer.length)) {
      throw new BodyLimitError(503, 'Too many large requests in progress, retry later');
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks, size);
}

/** Routes with a dedicated handler, which the passthrough must never forward. */
const OWN_ROUTES: ReadonlySet<string> = new Set([
  '/v2/signals',
  '/v3/signals',
  '/v1/usage-metrics',
  '/v3/usage-metrics',
]);

// Path without percent-encoding, backslash, empty segment or fragment. No
// CrowdSec client needs them in a CAPI path.
const PLAIN_PATH_RE = /^(?:\/[\w.~:@=+,-]+)+\/?$/;

/**
 * Decide what to do with a /v2/* or /v3/* URL: `own` is left to the router,
 * `forward` goes to CAPI, `invalid` is refused.
 *
 * `fetch` resolves dot segments, backslashes and fragments, and CAPI may
 * decode or fold the path further. Only plain paths are forwarded, so that
 * `/v2/./signals` or `/v2/%73ignals` cannot reach CAPI unfiltered.
 */
export function classifyCapiUrl(url: string): 'own' | 'forward' | 'invalid' {
  const path = url.split('?', 1)[0];
  if (!PLAIN_PATH_RE.test(path)) return 'invalid';
  if (path.split('/').some((segment) => segment === '.' || segment === '..')) return 'invalid';
  // Case and trailing-slash variants get the router's 404.
  return OWN_ROUTES.has(path.toLowerCase().replace(/\/$/, '')) ? 'own' : 'forward';
}
