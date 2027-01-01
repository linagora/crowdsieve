import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

// Mock environment variables for OIDC config tests
const originalEnv = process.env;

// Mock next/headers for session tests
vi.mock('next/headers', () => ({
  cookies: vi.fn(() => ({
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  })),
  headers: vi.fn(() => new Headers()),
}));

describe('OIDC Config', () => {
  beforeEach(() => {
    vi.resetModules();
    process.env = { ...originalEnv };
  });

  afterEach(() => {
    process.env = originalEnv;
  });

  describe('getOidcConfig', () => {
    it('should return null when OIDC is not configured', async () => {
      delete process.env.OIDC_ISSUER;
      delete process.env.OIDC_CLIENT_ID;

      const { getOidcConfig } = await import('../dashboard/lib/oidc/config.js');
      expect(getOidcConfig()).toBeNull();
    });

    it('should return null when only issuer is set', async () => {
      process.env.OIDC_ISSUER = 'https://auth.example.com';
      delete process.env.OIDC_CLIENT_ID;

      const { getOidcConfig } = await import('../dashboard/lib/oidc/config.js');
      expect(getOidcConfig()).toBeNull();
    });

    it('should return null when only client_id is set', async () => {
      delete process.env.OIDC_ISSUER;
      process.env.OIDC_CLIENT_ID = 'my-client';

      const { getOidcConfig } = await import('../dashboard/lib/oidc/config.js');
      expect(getOidcConfig()).toBeNull();
    });

    it('should return config when issuer and client_id are set', async () => {
      process.env.OIDC_ISSUER = 'https://auth.example.com';
      process.env.OIDC_CLIENT_ID = 'my-client';

      const { getOidcConfig } = await import('../dashboard/lib/oidc/config.js');
      const config = getOidcConfig();

      expect(config).toEqual({
        issuer: 'https://auth.example.com',
        clientId: 'my-client',
        clientSecret: undefined,
      });
    });

    it('should include client_secret when set', async () => {
      process.env.OIDC_ISSUER = 'https://auth.example.com';
      process.env.OIDC_CLIENT_ID = 'my-client';
      process.env.OIDC_CLIENT_SECRET = 'my-secret';

      const { getOidcConfig } = await import('../dashboard/lib/oidc/config.js');
      const config = getOidcConfig();

      expect(config).toEqual({
        issuer: 'https://auth.example.com',
        clientId: 'my-client',
        clientSecret: 'my-secret',
      });
    });
  });

  describe('isOidcEnabled', () => {
    it('should return false when OIDC is not configured', async () => {
      delete process.env.OIDC_ISSUER;
      delete process.env.OIDC_CLIENT_ID;

      const { isOidcEnabled } = await import('../dashboard/lib/oidc/config.js');
      expect(isOidcEnabled()).toBe(false);
    });

    it('should return true when OIDC is configured', async () => {
      process.env.OIDC_ISSUER = 'https://auth.example.com';
      process.env.OIDC_CLIENT_ID = 'my-client';

      const { isOidcEnabled } = await import('../dashboard/lib/oidc/config.js');
      expect(isOidcEnabled()).toBe(true);
    });
  });

  describe('getSessionSecret', () => {
    it('should return configured secret when valid', async () => {
      process.env.SESSION_SECRET = 'this-is-a-secret-with-32-chars!!';

      const { getSessionSecret } = await import('../dashboard/lib/oidc/config.js');
      expect(getSessionSecret()).toBe('this-is-a-secret-with-32-chars!!');
    });

    it('should throw in production when SESSION_SECRET is not configured', async () => {
      delete process.env.SESSION_SECRET;
      process.env.NODE_ENV = 'production';
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

      const { getSessionSecret, SessionSecretError, isSessionSecretUsable } = await import(
        '../dashboard/lib/oidc/config.js'
      );
      expect(() => getSessionSecret()).toThrow(SessionSecretError);
      expect(() => getSessionSecret()).toThrow(/at least 32 characters/);
      expect(isSessionSecretUsable()).toBe(false);
      // Logged once, not on every call.
      expect(errorSpy).toHaveBeenCalledTimes(1);
      errorSpy.mockRestore();
    });

    it('should throw in production when SESSION_SECRET is too short', async () => {
      process.env.SESSION_SECRET = 'short';
      process.env.NODE_ENV = 'production';
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

      const { getSessionSecret, SessionSecretError } = await import(
        '../dashboard/lib/oidc/config.js'
      );
      expect(() => getSessionSecret()).toThrow(SessionSecretError);
      errorSpy.mockRestore();
    });

    it('should never return the former public fallback secret', async () => {
      delete process.env.SESSION_SECRET;
      process.env.NODE_ENV = 'development';
      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

      const { getSessionSecret } = await import('../dashboard/lib/oidc/config.js');
      expect(getSessionSecret()).not.toBe('crowdsieve-dev-secret-32-chars!!');
      warnSpy.mockRestore();
    });

    it('should use a random per-process secret outside production, with a warning', async () => {
      delete process.env.SESSION_SECRET;
      process.env.NODE_ENV = 'development';
      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

      const { getSessionSecret } = await import('../dashboard/lib/oidc/config.js');
      const secret = getSessionSecret();
      expect(secret).toMatch(/^[0-9a-f]{64}$/);
      // Stable within the process, and shared through process.env.
      expect(getSessionSecret()).toBe(secret);
      expect(process.env.SESSION_SECRET).toBe(secret);
      expect(warnSpy).toHaveBeenCalledTimes(1);
      warnSpy.mockRestore();

      // Another process (fresh module) gets another secret.
      vi.resetModules();
      delete process.env.SESSION_SECRET;
      const warnSpy2 = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const again = await import('../dashboard/lib/oidc/config.js');
      expect(again.getSessionSecret()).not.toBe(secret);
      warnSpy2.mockRestore();
    });
  });

  describe('getActorClaim', () => {
    it('should default to "sub" when no actor claim env is set', async () => {
      delete process.env.OIDC_ACTOR_CLAIM;
      delete process.env.AUTH_ACTOR_CLAIM;

      const { getActorClaim } = await import('../dashboard/lib/oidc/config.js');
      expect(getActorClaim()).toBe('sub');
    });

    it.each(['sub', 'email', 'name'])(
      'should accept "%s" as a valid claim via OIDC_ACTOR_CLAIM',
      async (claim) => {
        delete process.env.AUTH_ACTOR_CLAIM;
        process.env.OIDC_ACTOR_CLAIM = claim;

        const { getActorClaim } = await import('../dashboard/lib/oidc/config.js');
        expect(getActorClaim()).toBe(claim);
      }
    );

    it('should accept arbitrary claim names (e.g. preferred_username)', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = 'preferred_username';

      const { getActorClaim } = await import('../dashboard/lib/oidc/config.js');
      expect(getActorClaim()).toBe('preferred_username');
    });

    it('should accept camelCase claim names like familyName', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = 'familyName';

      const { getActorClaim } = await import('../dashboard/lib/oidc/config.js');
      expect(getActorClaim()).toBe('familyName');
    });

    it('should preserve case (no longer lowercased)', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = '  Email  ';

      const { getActorClaim } = await import('../dashboard/lib/oidc/config.js');
      expect(getActorClaim()).toBe('Email');
    });

    it('should fall back to "sub" for empty string', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = '';

      const { getActorClaim } = await import('../dashboard/lib/oidc/config.js');
      expect(getActorClaim()).toBe('sub');
    });

    it('should fall back to "sub" for whitespace-only string', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = '   ';

      const { getActorClaim } = await import('../dashboard/lib/oidc/config.js');
      expect(getActorClaim()).toBe('sub');
    });

    it('should let AUTH_ACTOR_CLAIM win over OIDC_ACTOR_CLAIM', async () => {
      process.env.AUTH_ACTOR_CLAIM = 'familyName';
      process.env.OIDC_ACTOR_CLAIM = 'email';

      const { getActorClaim } = await import('../dashboard/lib/oidc/config.js');
      expect(getActorClaim()).toBe('familyName');
    });

    it('should fall back to OIDC_ACTOR_CLAIM when AUTH_ACTOR_CLAIM is empty', async () => {
      process.env.AUTH_ACTOR_CLAIM = '';
      process.env.OIDC_ACTOR_CLAIM = 'email';

      const { getActorClaim } = await import('../dashboard/lib/oidc/config.js');
      expect(getActorClaim()).toBe('email');
    });
  });

  describe('resolveActor', () => {
    const user = { sub: 'user-123', email: 'alice@example.com', name: 'Alice' };

    it('should return empty string for null/undefined user', async () => {
      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor(null)).toBe('');
      expect(resolveActor(undefined)).toBe('');
    });

    it('should default to sub when no actor claim env is set', async () => {
      delete process.env.OIDC_ACTOR_CLAIM;
      delete process.env.AUTH_ACTOR_CLAIM;

      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor(user)).toBe('user-123');
    });

    it('should use email when OIDC_ACTOR_CLAIM=email', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = 'email';

      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor(user)).toBe('alice@example.com');
    });

    it('should use name when OIDC_ACTOR_CLAIM=name', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = 'name';

      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor(user)).toBe('Alice');
    });

    it('should support arbitrary claim names (familyName)', async () => {
      process.env.AUTH_ACTOR_CLAIM = 'familyName';

      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor({ sub: 's', familyName: 'Doe' })).toBe('Doe');
    });

    it('should support arbitrary claim names (preferredUsername)', async () => {
      process.env.AUTH_ACTOR_CLAIM = 'preferredUsername';

      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor({ sub: 's', preferredUsername: 'alice' })).toBe('alice');
    });

    it('should fall back to sub when configured claim is missing on user', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = 'email';

      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor({ sub: 'user-456' })).toBe('user-456');
    });

    it('should fall back to sub when configured claim is empty/whitespace', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = 'email';

      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor({ sub: 'user-789', email: '   ' })).toBe('user-789');
    });

    it('should trim leading/trailing whitespace from the resolved claim', async () => {
      delete process.env.AUTH_ACTOR_CLAIM;
      process.env.OIDC_ACTOR_CLAIM = 'email';

      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor({ sub: 'user-x', email: '  alice@example.com  ' })).toBe(
        'alice@example.com'
      );
    });

    it('should trim sub when used as fallback', async () => {
      delete process.env.OIDC_ACTOR_CLAIM;
      delete process.env.AUTH_ACTOR_CLAIM;

      const { resolveActor } = await import('../dashboard/lib/oidc/session.js');
      expect(resolveActor({ sub: '  user-trim  ' })).toBe('user-trim');
    });
  });

  describe('getBaseUrl', () => {
    it('should return NEXTAUTH_URL when set', async () => {
      process.env.NEXTAUTH_URL = 'https://dashboard.example.com';

      const { getBaseUrl } = await import('../dashboard/lib/oidc/config.js');
      expect(getBaseUrl()).toBe('https://dashboard.example.com');
    });

    it('should return VERCEL_URL when NEXTAUTH_URL not set', async () => {
      delete process.env.NEXTAUTH_URL;
      process.env.VERCEL_URL = 'my-app.vercel.app';

      const { getBaseUrl } = await import('../dashboard/lib/oidc/config.js');
      expect(getBaseUrl()).toBe('https://my-app.vercel.app');
    });

    it('should return localhost when no URL configured', async () => {
      delete process.env.NEXTAUTH_URL;
      delete process.env.VERCEL_URL;

      const { getBaseUrl } = await import('../dashboard/lib/oidc/config.js');
      expect(getBaseUrl()).toBe('http://localhost:3000');
    });
  });
});

describe('Session Revocation', () => {
  beforeEach(async () => {
    vi.resetModules();
  });

  it('should revoke a session by sid', async () => {
    const { revokeSession, isSessionRevoked } = await import(
      '../dashboard/lib/oidc/revocation.js'
    );

    expect(isSessionRevoked('session-123', 'user-456')).toBe(false);

    revokeSession('session-123', 'user-456');

    expect(isSessionRevoked('session-123', 'user-456')).toBe(true);
  });

  it('should not affect other sessions when revoking one', async () => {
    const { revokeSession, isSessionRevoked } = await import(
      '../dashboard/lib/oidc/revocation.js'
    );

    revokeSession('session-123', 'user-456');

    expect(isSessionRevoked('session-123', 'user-456')).toBe(true);
    expect(isSessionRevoked('session-other', 'user-456')).toBe(false);
  });

  it('should revoke all sessions for a user', async () => {
    const { revokeAllUserSessions, isSessionRevoked } = await import(
      '../dashboard/lib/oidc/revocation.js'
    );

    revokeAllUserSessions('user-789');

    // Any session for this user should be revoked
    expect(isSessionRevoked('any-session', 'user-789')).toBe(true);
    expect(isSessionRevoked('another-session', 'user-789')).toBe(true);

    // But not for other users
    expect(isSessionRevoked('any-session', 'other-user')).toBe(false);
  });

  it('should return false for undefined sid', async () => {
    const { isSessionRevoked } = await import('../dashboard/lib/oidc/revocation.js');

    expect(isSessionRevoked(undefined, 'user-123')).toBe(false);
  });

  it('should revoke the sessions without sid of a revoked user', async () => {
    const { revokeAllUserSessions, isSessionRevoked } = await import(
      '../dashboard/lib/oidc/revocation.js'
    );

    revokeAllUserSessions('user-no-sid');

    expect(isSessionRevoked(undefined, 'user-no-sid')).toBe(true);
  });

  it('should accept a session opened after the user was revoked', async () => {
    const { revokeAllUserSessions, isSessionRevoked } = await import(
      '../dashboard/lib/oidc/revocation.js'
    );

    revokeAllUserSessions('user-back');

    expect(isSessionRevoked('s', 'user-back', { issuedAt: Date.now() - 1000 })).toBe(true);
    expect(isSessionRevoked('s', 'user-back', { issuedAt: Date.now() + 1000 })).toBe(false);
  });

  it('should purge revocations after 14 days, not before', async () => {
    const { revokeSession, revokeAllUserSessions, isSessionRevoked, cleanupRevocations } =
      await import('../dashboard/lib/oidc/revocation.js');
    const day = 24 * 60 * 60 * 1000;
    vi.useFakeTimers();
    try {
      revokeSession('sid-old', 'user-sid-old');
      revokeAllUserSessions('user-old');

      vi.advanceTimersByTime(13 * day);
      cleanupRevocations();
      expect(isSessionRevoked('sid-old', 'user-sid-old')).toBe(true);
      expect(isSessionRevoked(undefined, 'user-old')).toBe(true);

      vi.advanceTimersByTime(2 * day);
      cleanupRevocations();
      expect(isSessionRevoked('sid-old', 'user-sid-old')).toBe(false);
      expect(isSessionRevoked(undefined, 'user-old')).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it('should share revocations between two copies of the module', async () => {
    // Next.js may bundle the module separately for routes and pages.
    const first = await import('../dashboard/lib/oidc/revocation.js');
    vi.resetModules();
    const second = await import('../dashboard/lib/oidc/revocation.js');
    expect(second).not.toBe(first);

    first.revokeSession('sid-shared', 'user-shared');

    expect(second.isSessionRevoked('sid-shared', 'user-shared')).toBe(true);
  });
});

describe('Back-channel Logout Token Validation', () => {
  // Import the actual implementation to ensure tests match production behavior
  let validateLogoutTokenClaims: (
    claims: Partial<import('../dashboard/lib/oidc/validation.js').LogoutTokenClaims>
  ) => import('../dashboard/lib/oidc/validation.js').LogoutTokenValidationResult;

  beforeEach(async () => {
    const validation = await import('../dashboard/lib/oidc/validation.js');
    validateLogoutTokenClaims = validation.validateLogoutTokenClaims;
  });

  it('should accept valid logout token with sub and sid', () => {
    const token = {
      iss: 'https://auth.example.com',
      sub: 'user-123',
      sid: 'session-456',
      aud: 'my-client',
      iat: Date.now() / 1000,
      jti: 'unique-id',
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    };

    expect(validateLogoutTokenClaims(token)).toEqual({ valid: true });
  });

  it('should accept valid logout token with only sub', () => {
    const token = {
      iss: 'https://auth.example.com',
      sub: 'user-123',
      aud: 'my-client',
      iat: Date.now() / 1000,
      jti: 'unique-id',
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    };

    expect(validateLogoutTokenClaims(token)).toEqual({ valid: true });
  });

  it('should accept valid logout token with only sid', () => {
    const token = {
      iss: 'https://auth.example.com',
      sid: 'session-456',
      aud: 'my-client',
      iat: Date.now() / 1000,
      jti: 'unique-id',
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    };

    expect(validateLogoutTokenClaims(token)).toEqual({ valid: true });
  });

  it('should reject token without backchannel-logout event', () => {
    const token = {
      iss: 'https://auth.example.com',
      sub: 'user-123',
      aud: 'my-client',
      iat: Date.now() / 1000,
      jti: 'unique-id',
      events: {} as { 'http://schemas.openid.net/event/backchannel-logout': Record<string, never> },
    };

    expect(validateLogoutTokenClaims(token)).toEqual({
      valid: false,
      error: 'missing backchannel-logout event',
    });
  });

  it('should reject token with nonce', () => {
    const token = {
      iss: 'https://auth.example.com',
      sub: 'user-123',
      aud: 'my-client',
      iat: Date.now() / 1000,
      jti: 'unique-id',
      nonce: 'should-not-be-here',
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    };

    expect(validateLogoutTokenClaims(token)).toEqual({
      valid: false,
      error: 'logout token must not contain nonce',
    });
  });

  it('should reject token without sub or sid', () => {
    const token = {
      iss: 'https://auth.example.com',
      aud: 'my-client',
      iat: Date.now() / 1000,
      jti: 'unique-id',
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    };

    expect(validateLogoutTokenClaims(token)).toEqual({
      valid: false,
      error: 'logout token must contain sub or sid',
    });
  });
});

describe('OIDC Client', () => {
  beforeEach(() => {
    vi.resetModules();
    process.env = { ...originalEnv };
  });

  afterEach(() => {
    process.env = originalEnv;
  });

  it('should return null when OIDC is not configured', async () => {
    delete process.env.OIDC_ISSUER;
    delete process.env.OIDC_CLIENT_ID;

    const { getOidcClient } = await import('../dashboard/lib/oidc/client.js');
    const client = await getOidcClient();

    expect(client).toBeNull();
  });

  it('should clear cache when clearOidcClientCache is called', async () => {
    const { clearOidcClientCache } = await import('../dashboard/lib/oidc/client.js');

    // This should not throw
    clearOidcClientCache();
  });
});

describe('JWE Key Management', () => {
  beforeEach(() => {
    vi.resetModules();
    process.env = { ...originalEnv };
  });

  afterEach(() => {
    process.env = originalEnv;
  });

  it('should return false when JWE is not enabled', async () => {
    delete process.env.JWE_ENABLED;

    const { isJweEnabled } = await import('../dashboard/lib/oidc/keys.js');
    expect(isJweEnabled()).toBe(false);
  });

  it('should return true when JWE is enabled', async () => {
    process.env.JWE_ENABLED = 'true';

    const { isJweEnabled } = await import('../dashboard/lib/oidc/keys.js');
    expect(isJweEnabled()).toBe(true);
  });

  it('should return null keys when JWE is not enabled', async () => {
    delete process.env.JWE_ENABLED;

    const { getEncryptionKeys } = await import('../dashboard/lib/oidc/keys.js');
    const keys = await getEncryptionKeys();
    expect(keys).toBeNull();
  });

  it('should generate encryption keys when JWE is enabled', async () => {
    process.env.JWE_ENABLED = 'true';

    const { getEncryptionKeys, clearKeysCache } = await import('../dashboard/lib/oidc/keys.js');
    clearKeysCache();

    const keys = await getEncryptionKeys();
    expect(keys).not.toBeNull();
    expect(keys?.current.privateKey).toBeDefined();
    expect(keys?.current.publicKey).toBeDefined();
    expect(keys?.current.kid).toMatch(/^crowdsieve-enc-/);
  });

  it('should return empty JWKS when JWE and JWS are not enabled', async () => {
    delete process.env.JWE_ENABLED;
    delete process.env.JWS_ENABLED;

    const { getPublicJWKS } = await import('../dashboard/lib/oidc/keys.js');
    const jwks = await getPublicJWKS();
    expect(jwks).toEqual({ keys: [] });
  });

  it('should return JWKS with encryption key when JWE is enabled', async () => {
    process.env.JWE_ENABLED = 'true';
    delete process.env.JWS_ENABLED;

    const { getPublicJWKS, clearKeysCache } = await import('../dashboard/lib/oidc/keys.js');
    clearKeysCache();

    const jwks = await getPublicJWKS();
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]).toHaveProperty('use', 'enc');
    expect(jwks.keys[0]).toHaveProperty('alg', 'RSA-OAEP-256');
    expect(jwks.keys[0]).toHaveProperty('kid');
    expect(jwks.keys[0]).toHaveProperty('kty', 'RSA');
  });

  it('should cache encryption keys between calls', async () => {
    process.env.JWE_ENABLED = 'true';

    const { getEncryptionKeys, clearKeysCache } = await import('../dashboard/lib/oidc/keys.js');
    clearKeysCache();

    const keys1 = await getEncryptionKeys();
    const keys2 = await getEncryptionKeys();

    expect(keys1?.current.kid).toBe(keys2?.current.kid);
  });
});

describe('JWS Key Management with Rotation', () => {
  beforeEach(() => {
    vi.resetModules();
    process.env = { ...originalEnv };
  });

  afterEach(() => {
    process.env = originalEnv;
  });

  it('should return false when JWS is not enabled', async () => {
    delete process.env.JWS_ENABLED;

    const { isJwsEnabled } = await import('../dashboard/lib/oidc/keys.js');
    expect(isJwsEnabled()).toBe(false);
  });

  it('should return true when JWS is enabled', async () => {
    process.env.JWS_ENABLED = 'true';

    const { isJwsEnabled } = await import('../dashboard/lib/oidc/keys.js');
    expect(isJwsEnabled()).toBe(true);
  });

  it('should generate signing keys with next, current, and null previous', async () => {
    process.env.JWS_ENABLED = 'true';

    const { getSigningKeys, clearKeysCache } = await import('../dashboard/lib/oidc/keys.js');
    clearKeysCache();

    const keys = await getSigningKeys();
    expect(keys).not.toBeNull();
    expect(keys?.next.kid).toMatch(/^crowdsieve-sig-/);
    expect(keys?.current.kid).toMatch(/^crowdsieve-sig-/);
    expect(keys?.previous).toBeNull();
    // next and current should be different keys
    expect(keys?.next.kid).not.toBe(keys?.current.kid);
  });

  it('should return JWKS with signing keys when JWS is enabled', async () => {
    process.env.JWS_ENABLED = 'true';
    delete process.env.JWE_ENABLED;

    const { getPublicJWKS, clearKeysCache } = await import('../dashboard/lib/oidc/keys.js');
    clearKeysCache();

    const jwks = await getPublicJWKS();
    // Should have 2 keys (current and next, no previous yet)
    expect(jwks.keys.length).toBe(2);
    expect(jwks.keys[0]).toHaveProperty('use', 'sig');
    expect(jwks.keys[0]).toHaveProperty('alg', 'RS256');
  });

  it('should return JWKS with both signing and encryption keys', async () => {
    process.env.JWS_ENABLED = 'true';
    process.env.JWE_ENABLED = 'true';

    const { getPublicJWKS, clearKeysCache } = await import('../dashboard/lib/oidc/keys.js');
    clearKeysCache();

    const jwks = await getPublicJWKS();
    // Should have 3 keys: 2 signing (current, next) + 1 encryption
    expect(jwks.keys.length).toBe(3);

    const sigKeys = jwks.keys.filter((k: { use?: string }) => k.use === 'sig');
    const encKeys = jwks.keys.filter((k: { use?: string }) => k.use === 'enc');

    expect(sigKeys.length).toBe(2);
    expect(encKeys.length).toBe(1);
  });

  it('should rotate keys and keep previous', async () => {
    process.env.JWS_ENABLED = 'true';
    process.env.JWE_ENABLED = 'true';

    const { getSigningKeys, getEncryptionKeys, forceRotation, clearKeysCache } = await import(
      '../dashboard/lib/oidc/keys.js'
    );
    clearKeysCache();

    // Get initial keys
    const initialSig = await getSigningKeys();
    const initialEnc = await getEncryptionKeys();

    const initialCurrentSigKid = initialSig?.current.kid;
    const initialNextSigKid = initialSig?.next.kid;
    const initialEncKid = initialEnc?.current.kid;

    // Force rotation
    await forceRotation();

    // Get rotated keys
    const rotatedSig = await getSigningKeys();
    const rotatedEnc = await getEncryptionKeys();

    // After rotation: next -> current -> previous
    expect(rotatedSig?.current.kid).toBe(initialNextSigKid);
    expect(rotatedSig?.previous?.kid).toBe(initialCurrentSigKid);
    expect(rotatedSig?.next.kid).not.toBe(initialNextSigKid); // new next key

    // Encryption: current -> previous
    expect(rotatedEnc?.previous?.kid).toBe(initialEncKid);
    expect(rotatedEnc?.current.kid).not.toBe(initialEncKid); // new current key
  });

  it('should provide decryption keys including previous', async () => {
    process.env.JWE_ENABLED = 'true';

    const { getDecryptionKeys, forceRotation, clearKeysCache } = await import(
      '../dashboard/lib/oidc/keys.js'
    );
    clearKeysCache();

    // Initially only current key
    let decryptionKeys = await getDecryptionKeys();
    expect(decryptionKeys.length).toBe(1);

    // After rotation, should have current and previous
    await forceRotation();
    decryptionKeys = await getDecryptionKeys();
    expect(decryptionKeys.length).toBe(2);
  });

  it('should not auto-rotate when JWE_KEY_ROTATION_DAYS is not set', async () => {
    process.env.JWS_ENABLED = 'true';
    delete process.env.JWE_KEY_ROTATION_DAYS;

    const { getSigningKeys, clearKeysCache } = await import('../dashboard/lib/oidc/keys.js');
    clearKeysCache();

    const keys1 = await getSigningKeys();
    const kid1 = keys1?.current.kid;

    // Call again - should not rotate since no rotation days configured
    const keys2 = await getSigningKeys();
    expect(keys2?.current.kid).toBe(kid1);
  });

  it('should not auto-rotate when JWE_KEY_ROTATION_DAYS is invalid', async () => {
    process.env.JWS_ENABLED = 'true';
    process.env.JWE_KEY_ROTATION_DAYS = 'invalid';

    const { getSigningKeys, clearKeysCache } = await import('../dashboard/lib/oidc/keys.js');
    clearKeysCache();

    const keys1 = await getSigningKeys();
    const kid1 = keys1?.current.kid;

    // Call again - should not rotate since rotation days is invalid
    const keys2 = await getSigningKeys();
    expect(keys2?.current.kid).toBe(kid1);
  });
});

describe('Open Redirect Prevention', () => {
  // Import the actual implementation to ensure tests match production behavior
  let isSafeRedirect: (path: string | undefined) => path is string;

  beforeEach(async () => {
    const validation = await import('../dashboard/lib/oidc/validation.js');
    isSafeRedirect = validation.isSafeRedirect;
  });

  it('should allow valid relative paths', () => {
    expect(isSafeRedirect('/')).toBe(true);
    expect(isSafeRedirect('/dashboard')).toBe(true);
    expect(isSafeRedirect('/alerts/123')).toBe(true);
    expect(isSafeRedirect('/stats?filter=today')).toBe(true);
  });

  it('should allow paths with colons in query parameters', () => {
    expect(isSafeRedirect('/time?hour=12:30:00')).toBe(true);
    expect(isSafeRedirect('/search?q=foo:bar')).toBe(true);
  });

  it('should reject undefined or empty paths', () => {
    expect(isSafeRedirect(undefined)).toBe(false);
    expect(isSafeRedirect('')).toBe(false);
  });

  it('should reject absolute URLs with protocol', () => {
    expect(isSafeRedirect('https://evil.com')).toBe(false);
    expect(isSafeRedirect('http://evil.com')).toBe(false);
    expect(isSafeRedirect('javascript:alert(1)')).toBe(false);
    expect(isSafeRedirect('data:text/html,<script>alert(1)</script>')).toBe(false);
  });

  it('should reject protocol-relative URLs', () => {
    expect(isSafeRedirect('//evil.com')).toBe(false);
    expect(isSafeRedirect('//evil.com/path')).toBe(false);
  });

  it('should reject paths not starting with /', () => {
    expect(isSafeRedirect('evil.com')).toBe(false);
    expect(isSafeRedirect('../evil')).toBe(false);
  });

  it('should reject backslash redirects, encoded or not', () => {
    for (const p of ['/\\example.org', '/%5Cexample.org', '/%5cexample.org', '/\\\\example.org']) {
      expect(isSafeRedirect(p)).toBe(false);
    }
    // The login page receives query parameters already percent-decoded.
    expect(isSafeRedirect(decodeURIComponent('/%5Cexample.org'))).toBe(false);
    expect(isSafeRedirect('/dashboard')).toBe(true);
  });

  it('should reject paths a browser resolves to another host', () => {
    for (const p of [
      '/\\evil.com',
      '/\\/evil.com',
      '/\t/evil.com',
      '/\t\\evil.com',
      '/\n/evil.com',
      '/\r/evil.com',
    ]) {
      expect(isSafeRedirect(p)).toBe(false);
      // invariant: whatever is accepted stays on the dashboard
    }
    for (const p of ['/', '/dashboard', '/stats?filter=today', '/time?hour=12:30:00']) {
      expect(isSafeRedirect(p)).toBe(true);
      expect(new URL(p, 'https://dashboard.example/').origin).toBe('https://dashboard.example');
    }
  });

  it('should reject non-string values (repeated query parameter)', () => {
    expect(() => isSafeRedirect(['/a', '/b'] as unknown as string)).not.toThrow();
    expect(isSafeRedirect(['/a', '/b'] as unknown as string)).toBe(false);
  });
});

describe('Post-login redirect (#74)', () => {
  // Import the actual implementation to ensure tests match production behavior
  let buildLoginHref: typeof import('../dashboard/lib/oidc/loginRedirect.js').buildLoginHref;
  let resolvePostLoginPath: typeof import('../dashboard/lib/oidc/loginRedirect.js').resolvePostLoginPath;

  beforeEach(async () => {
    const mod = await import('../dashboard/lib/oidc/loginRedirect.js');
    buildLoginHref = mod.buildLoginHref;
    resolvePostLoginPath = mod.resolvePostLoginPath;
  });

  it('should forward the requested page, query string included', () => {
    expect(buildLoginHref('/decisions?ip=203.0.113.7')).toBe(
      '/api/auth/login?redirect=%2Fdecisions%3Fip%3D203.0.113.7'
    );
    expect(resolvePostLoginPath('/decisions?ip=203.0.113.7')).toBe('/decisions?ip=203.0.113.7');
    expect(resolvePostLoginPath('/alerts?status=filtered&machine=qa-agent')).toBe(
      '/alerts?status=filtered&machine=qa-agent'
    );
  });

  it('should drop an unsafe redirect and fall back to the home page', () => {
    const unsafe = ['https://evil.com', '//evil.com', 'javascript:alert(1)', '', undefined];
    for (const value of unsafe) {
      expect(buildLoginHref(value)).toBe('/api/auth/login');
      expect(resolvePostLoginPath(value)).toBe('/');
    }
  });

  it('should keep the default login link when no redirect is requested', () => {
    expect(buildLoginHref(undefined)).toBe('/api/auth/login');
  });
});
