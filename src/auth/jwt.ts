/**
 * Best-effort decode of the claims of a JWT carried by an `Authorization`
 * header. The signature is NOT verified. Returns `undefined` when the header
 * is missing or malformed.
 */
function decodeJwtClaims(authHeader: string | undefined): Record<string, unknown> | undefined {
  if (!authHeader) return undefined;
  const m = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  const token = m ? m[1] : authHeader.trim();
  const parts = token.split('.');
  if (parts.length < 2) return undefined;
  try {
    const claims: unknown = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8'));
    return claims && typeof claims === 'object' ? (claims as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Best-effort decode of the machine id (`id` claim) of a CrowdSec machine JWT,
 * as carried by the `Authorization` header of LAPI -> CAPI traffic.
 *
 * The signature is NOT verified here: CrowdSieve does not hold CAPI's key.
 * The claim can only be trusted once CAPI has accepted this exact header,
 * i.e. after a `ClientValidator.validate` result with `authenticated: true`
 * (the validation cache is keyed on a hash of the full header, so a cached
 * result covers the same claims). Without that, treat the value as a label.
 *
 * Returns `undefined` when the header is missing or malformed.
 */
export function extractJwtMachineId(authHeader: string | undefined): string | undefined {
  const claims = decodeJwtClaims(authHeader);
  // CrowdSec emits `id` for machine tokens.
  const id = claims?.id ?? claims?.machine_id ?? claims?.sub;
  return typeof id === 'string' && id.length > 0 ? id : undefined;
}

/**
 * Expiry (`exp` claim) of a JWT in Unix ms, or `undefined` when it has none.
 * Not verified either: only use it to trust a token for a shorter time.
 */
export function extractJwtExpiry(authHeader: string | undefined): number | undefined {
  const exp = decodeJwtClaims(authHeader)?.exp;
  return typeof exp === 'number' && Number.isFinite(exp) ? exp * 1000 : undefined;
}
