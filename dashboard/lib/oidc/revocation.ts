/**
 * SECURITY: In-memory session revocation store
 *
 * This module tracks sessions revoked by OIDC back-channel logout or by the
 * dashboard's own sign-out. The session itself lives in the cookie, so a copy
 * of the cookie stays usable until it expires unless it is revoked here.
 *
 * LIMITATIONS (production considerations):
 * - In-memory only: revocations are lost on server restart
 * - Single instance: not shared across multiple servers. With several
 *   replicas, only the one that received the logout rejects the session; the
 *   others accept it until it expires (see docs/oidc-authentication.md)
 *
 * SECURITY NOTES:
 * - Revocations are checked on every authenticated request (via isSessionValid)
 * - TTL prevents unbounded memory growth from revocation records
 */

interface RevokedSession {
  sid: string;
  sub: string;
  revokedAt: number;
}

interface RevocationStore {
  /** Map of sid (or local session id) -> revocation info */
  revokedSessions: Map<string, RevokedSession>;
  /** Individual revoked sessions by user (sub -> Set of sids) */
  revokedByUser: Map<string, Set<string>>;
  /** sub -> time at which all the sessions of this user were revoked */
  userRevokedAt: Map<string, number>;
}

// Kept on globalThis: Next.js may load this module once for the route handlers
// and once for the pages, and both must see the same revocations.
const STORE_KEY = Symbol.for('crowdsieve.revocations');
const globalStore = globalThis as typeof globalThis & { [STORE_KEY]?: RevocationStore };
const { revokedSessions, revokedByUser, userRevokedAt } = (globalStore[STORE_KEY] ??= {
  revokedSessions: new Map(),
  revokedByUser: new Map(),
  userRevokedAt: new Map(),
});

// How long to keep revocation records: 14 days, the lifetime of the
// iron-session seal, after which the cookie is rejected anyway.
const REVOCATION_TTL_MS = 14 * 24 * 60 * 60 * 1000;

export function revokeSession(sid: string, sub: string): void {
  revokedSessions.set(sid, {
    sid,
    sub,
    revokedAt: Date.now(),
  });

  // Track by user
  if (!revokedByUser.has(sub)) {
    revokedByUser.set(sub, new Set());
  }
  revokedByUser.get(sub)!.add(sid);
}

export function revokeAllUserSessions(sub: string): void {
  // Sessions opened later are not affected
  userRevokedAt.set(sub, Date.now());
}

/**
 * Whether a session is revoked. `sid` comes from the provider and may be
 * missing. `id` and `issuedAt` are set by the dashboard at sign-in; a session
 * without `issuedAt` was opened before they existed and counts as older than
 * any revocation.
 */
export function isSessionRevoked(
  sid: string | undefined,
  sub: string,
  { id, issuedAt = 0 }: { id?: string; issuedAt?: number } = {}
): boolean {
  // Check if all sessions for this user were revoked since sign-in
  const revokedAt = userRevokedAt.get(sub);
  if (revokedAt !== undefined && issuedAt <= revokedAt) {
    return true;
  }

  // Check if this specific session is revoked
  return [sid, id].some((key) => !!key && revokedSessions.has(key));
}

// Cleanup old revocation records
export function cleanupRevocations(): void {
  const now = Date.now();
  const cutoff = now - REVOCATION_TTL_MS;

  for (const [sid, info] of revokedSessions) {
    if (info.revokedAt < cutoff) {
      revokedSessions.delete(sid);
      const userSids = revokedByUser.get(info.sub);
      if (userSids) {
        userSids.delete(sid);
        // Clean up empty Sets to prevent memory leak
        if (userSids.size === 0) {
          revokedByUser.delete(info.sub);
        }
      }
    }
  }

  for (const [sub, revokedAt] of userRevokedAt) {
    if (revokedAt < cutoff) userRevokedAt.delete(sub);
  }
}

// Run cleanup periodically (every hour)
// Only in Node.js runtime, not Edge runtime
if (typeof setInterval === 'function') {
  try {
    setInterval(cleanupRevocations, 60 * 60 * 1000);
  } catch {
    // Edge runtime doesn't support long-running timers
  }
}
