import { createHash, timingSafeEqual } from 'crypto';

/**
 * Compare a received API key with the expected one in constant time. Digests
 * are compared, so the length of the key does not leak either.
 */
export function apiKeyMatches(given: unknown, expected: string): boolean {
  if (typeof given !== 'string') return false;
  const digest = (value: string) => createHash('sha256').update(value).digest();
  return timingSafeEqual(digest(given), digest(expected));
}
