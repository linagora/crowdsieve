import Fastify, { FastifyInstance, FastifyError, FastifyRequest } from 'fastify';
import compress from '@fastify/compress';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import { TypeBoxTypeProvider } from '@fastify/type-provider-typebox';
import type { Config } from '../config/index.js';
import type { FilterEngine } from '../filters/index.js';
import type { AlertStorage } from '../storage/index.js';
import type { ClientValidator } from '../validation/index.js';
import type { ReplicationService } from '../replication/index.js';
import type { StatusService } from '../status/index.js';
import type { NotificationService } from '../notifications/index.js';
import type { AppLogger } from '../logging.js';
import { apiKeyMatches } from '../auth/apiKey.js';
import { HealthResponse } from './routes/schemas.js';
import {
  BodyBudget,
  BodyLimitError,
  classifyCapiUrl,
  readBoundedBody,
  DEFAULT_LAPI_RATE_LIMIT_MAX,
  DEFAULT_MAX_PASSTHROUGH_BODY_BYTES,
  LAPI_RATE_LIMIT_WINDOW_MS,
  PASSTHROUGH_CONCURRENT_BODIES,
} from './limits.js';

/**
 * Validate CORS origin - must be empty or a valid URL
 */
function validateCorsOrigin(origin: string | undefined): string | false {
  if (!origin) return false;

  try {
    const url = new URL(origin);
    // Only allow http/https protocols
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return false;
    }
    return origin;
  } catch {
    return false;
  }
}

/** Dashboard API and health check; every other URL is LAPI-facing. */
function isDashboardRoute(request: FastifyRequest): boolean {
  // Matched route, not the raw URL, which can be written in several ways.
  const route = request.routeOptions.url;
  return route !== undefined && (route.startsWith('/api/') || route === '/health');
}

export interface ProxyServerDeps {
  config: Config;
  filterEngine: FilterEngine;
  storage: AlertStorage;
  logger: AppLogger;
  clientValidator?: ClientValidator;
  replicationService?: ReplicationService;
  statusService?: StatusService;
  notificationService?: NotificationService;
}

export async function createProxyServer(deps: ProxyServerDeps): Promise<FastifyInstance> {
  const {
    config,
    filterEngine,
    storage,
    logger,
    clientValidator,
    replicationService,
    statusService,
    notificationService,
  } = deps;

  // Validate that clientValidator is provided when enabled
  if (config.client_validation?.enabled && !clientValidator) {
    throw new Error('client_validation.enabled is true but clientValidator was not provided');
  }

  const app = Fastify({
    logger: false, // We use our own logger
    bodyLimit: 1048576, // 1MB max request body
    connectionTimeout: 60000, // 60s - close idle connections
    requestTimeout: 30000, // 30s - max time to receive request body
  }).withTypeProvider<TypeBoxTypeProvider>();

  // Render schema validation errors with the same shape as our other 4xx
  // responses ({ error: string }) so dashboard error handling stays uniform.
  app.setSchemaErrorFormatter((errors, dataVar) => {
    const first = errors[0];
    const path = first?.instancePath || '';
    const message = first?.message || 'Invalid request';
    const err = new Error(`${dataVar}${path} ${message}`.trim()) as Error & {
      statusCode?: number;
    };
    err.statusCode = 400;
    return err;
  });

  // Security headers
  await app.register(helmet, {
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
      },
    },
    // Enable HSTS only in production to avoid issues on non-HTTPS environments
    hsts:
      process.env.NODE_ENV === 'production'
        ? { maxAge: 60 * 60 * 24 * 180, includeSubDomains: true, preload: false }
        : false,
    referrerPolicy: { policy: 'no-referrer' },
  });

  // Compression: decompress incoming requests and compress responses
  await app.register(compress, {
    requestEncodings: ['gzip', 'deflate'], // Decompress incoming requests
    encodings: ['gzip', 'deflate'], // Compress responses
  });

  // Rate limiting - only for external requests, not internal dashboard server
  const rateLimitMax = parseInt(process.env.RATE_LIMIT_MAX || '100', 10);
  const rateLimitWindow = parseInt(process.env.RATE_LIMIT_WINDOW || '60000', 10);
  // DASHBOARD_API_KEY is always set (generated at startup if not provided)
  const dashboardApiKey = process.env.DASHBOARD_API_KEY;
  await app.register(rateLimit, {
    max: isNaN(rateLimitMax) || rateLimitMax < 1 ? 100 : rateLimitMax,
    timeWindow: isNaN(rateLimitWindow) || rateLimitWindow < 1000 ? 60000 : rateLimitWindow,
    allowList: (request) => {
      // LAPI-facing routes have their own, higher limit (see below)
      if (!isDashboardRoute(request)) {
        return true;
      }
      // Exclude requests with valid dashboard API key (internal server-to-server)
      if (dashboardApiKey && apiKeyMatches(request.headers['x-api-key'], dashboardApiKey)) {
        return true;
      }
      // In development, exclude localhost requests based on connection IP
      if (process.env.NODE_ENV !== 'production') {
        const clientIp = (request.ip || '').replace('::ffff:', '');
        if (clientIp === '127.0.0.1' || clientIp === '::1') {
          return true;
        }
      }
      return false;
    },
  });

  // CORS - restrictive by default, validate origin URL
  await app.register(cors, {
    origin: validateCorsOrigin(process.env.CORS_ORIGIN),
    credentials: true,
    methods: ['GET', 'POST'],
  });

  // Decorate with dependencies
  app.decorate('config', config);
  app.decorate('filterEngine', filterEngine);
  app.decorate('storage', storage);
  app.decorate('proxyLogger', logger);
  app.decorate('clientValidator', clientValidator);
  app.decorate('replicationService', replicationService);
  app.decorate('statusService', statusService);
  app.decorate('notificationService', notificationService);

  // Rate limit of the LAPI-facing URLs, per client IP. Registered before the
  // passthrough hook, which answers before any route-level hook runs.
  const lapiRateLimitMax = config.proxy.lapi_rate_limit_max ?? DEFAULT_LAPI_RATE_LIMIT_MAX;
  if (lapiRateLimitMax > 0) {
    const checkLapiRate = app.createRateLimit({
      max: lapiRateLimitMax,
      timeWindow: LAPI_RATE_LIMIT_WINDOW_MS,
      allowList: [],
    });
    let lastWarningAt = 0;
    app.addHook('onRequest', async (request, reply) => {
      if (isDashboardRoute(request)) return;
      const rate = await checkLapiRate(request);
      if (rate.isAllowed || !rate.isExceeded) return;
      const now = Date.now();
      if (now - lastWarningAt >= LAPI_RATE_LIMIT_WINDOW_MS) {
        lastWarningAt = now;
        logger.warn(
          { clientIp: request.ip, max: lapiRateLimitMax },
          'LAPI-side rate limit exceeded (see proxy.lapi_rate_limit_max)'
        );
      }
      return reply
        .code(429)
        .header('retry-after', rate.ttlInSeconds)
        .header('connection', 'close')
        .send({ error: 'Too many requests' });
    });
  }

  const maxPassthroughBody =
    config.proxy.max_passthrough_body_bytes ?? DEFAULT_MAX_PASSTHROUGH_BODY_BYTES;
  const passthroughBudget = new BodyBudget(maxPassthroughBody * PASSTHROUGH_CONCURRENT_BODIES);

  // CAPI passthrough hook - forwards /v2/* and /v3/* requests to CAPI
  // except /v2/signals which has its own handler with filtering logic
  app.addHook('onRequest', async (request, reply) => {
    const url = request.url;

    // Only intercept /v2/* and /v3/* routes
    if (!url.startsWith('/v2/') && !url.startsWith('/v3/')) {
      return; // Let other routes handle this
    }

    // Skip routes that have their own handlers (signals filtering, usage-metrics
    // capture). Without this, the catch-all forward hook responds before
    // Fastify routing reaches the dedicated route.
    const target = classifyCapiUrl(url);
    if (target === 'own') {
      return;
    }
    if (target === 'invalid') {
      logger.warn({ method: request.method, url, clientIp: request.ip }, 'Refused CAPI path');
      return reply.code(400).header('connection', 'close').send({ error: 'Invalid path' });
    }

    const capiUrl = config.proxy.capi_url;
    const targetUrl = `${capiUrl}${url}`;

    logger.debug({ method: request.method, url, clientIp: request.ip }, 'Forwarded request');

    const reservation = passthroughBudget.reserve();
    try {
      // Forward all headers except hop-by-hop headers that shouldn't be proxied
      const headersToSkip = new Set([
        'host',
        'connection',
        'keep-alive',
        'transfer-encoding',
        'content-length',
        'te',
        'trailer',
        'expect', // already answered by Node, and refused by fetch
        'upgrade',
        // Dashboard credentials / audit identity must never reach CAPI
        'x-api-key',
        'x-crowdsieve-actor',
      ]);

      const headers: Record<string, string> = {};

      for (const [key, value] of Object.entries(request.headers)) {
        const lowerKey = key.toLowerCase();
        if (!headersToSkip.has(lowerKey) && typeof value === 'string') {
          headers[key] = value;
        }
      }

      // Read raw body for POST/PUT/PATCH. This hook runs before Fastify's
      // parsers, so `bodyLimit` does not apply here.
      let body: Buffer | undefined;
      if (['POST', 'PUT', 'PATCH'].includes(request.method)) {
        if (Number(request.headers['content-length']) > maxPassthroughBody) {
          throw new BodyLimitError(413, 'Payload too large');
        }
        const received = await readBoundedBody(request.raw, maxPassthroughBody, reservation);
        if (received.length > 0) {
          body = received;
        }
      }

      const fetchOptions: RequestInit = {
        method: request.method,
        headers,
        signal: AbortSignal.timeout(config.proxy.timeout_ms),
      };

      if (body) {
        fetchOptions.body = body;
      }

      const response = await fetch(targetUrl, fetchOptions);
      const responseBody = await response.arrayBuffer();

      // Log errors from CAPI
      if (response.status >= 400) {
        const bodyText = new TextDecoder().decode(responseBody);
        logger.warn({ status: response.status, url, error: bodyText }, 'CAPI returned error');
      }

      // Forward status and headers
      reply.code(response.status);

      const contentType = response.headers.get('content-type');
      if (contentType) {
        reply.header('content-type', contentType);
      }

      reply.send(Buffer.from(responseBody));
    } catch (err) {
      if (err instanceof BodyLimitError) {
        logger.warn({ url, clientIp: request.ip, reason: err.message }, 'Refused request body');
        return reply
          .code(err.statusCode)
          .header('connection', 'close')
          .send({ error: err.message });
      }
      logger.error({ err, url }, 'Failed to forward request');
      reply.code(502).send({ error: 'Failed to forward to CAPI' });
    } finally {
      reservation.release();
    }
  });

  // Global error handler
  app.setErrorHandler((error: FastifyError, request, reply) => {
    // Client-side errors (4xx) are logged as warnings, server errors (5xx) as errors
    const isClientError = error.statusCode && error.statusCode >= 400 && error.statusCode < 500;
    const logData: Record<string, unknown> = {
      err: error,
      method: request.method,
      url: request.url,
      clientIp: request.ip,
    };

    // Add extra context for content-length errors
    if (error.code === 'FST_ERR_CTP_INVALID_CONTENT_LENGTH') {
      logData.contentLength = request.headers['content-length'];
      logData.contentEncoding = request.headers['content-encoding'];
      logData.transferEncoding = request.headers['transfer-encoding'];
    }

    if (isClientError) {
      logger.warn(logData, 'Client request error');
    } else {
      logger.error(logData, 'Request error');
    }

    // Don't expose internal errors to clients
    reply.code(error.statusCode || 500).send({
      error: error.statusCode ? error.message : 'Internal Server Error',
    });
  });

  // Health check endpoint
  app.get(
    '/health',
    {
      schema: {
        tags: ['health'],
        summary: 'Liveness probe',
        description: 'Returns the proxy status and current server timestamp.',
        response: {
          200: HealthResponse,
        },
      },
    },
    async () => {
      return { status: 'ok', timestamp: new Date().toISOString() };
    }
  );

  // Register routes
  await app.register(import('./routes/api.js'));
  await app.register(import('./routes/signals.js'));
  await app.register(import('./routes/usage-metrics.js'));

  return app;
}

// Extend Fastify types
declare module 'fastify' {
  interface FastifyInstance {
    config: Config;
    filterEngine: FilterEngine;
    storage: AlertStorage;
    proxyLogger: AppLogger;
    clientValidator?: ClientValidator;
    replicationService?: ReplicationService;
    statusService?: StatusService;
    notificationService?: NotificationService;
  }
}
