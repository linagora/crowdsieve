import { timingSafeEqual } from 'crypto';

/**
 * Compare a received API key with the expected one in constant time. Lengths
 * are compared in bytes: timingSafeEqual throws when they differ.
 */
export function apiKeyMatches(given: unknown, expected: string): boolean {
  if (typeof given !== 'string') return false;
  const givenBytes = Buffer.from(given);
  const expectedBytes = Buffer.from(expected);
  return givenBytes.length === expectedBytes.length && timingSafeEqual(givenBytes, expectedBytes);
}
