/**
 * Startup checks of the dashboard authentication configuration.
 *
 * Called once per server process by `instrumentation.ts` (Node.js runtime),
 * before the first request is served, so that misconfigurations show up in
 * the logs at startup rather than on the first sign-in attempt.
 */

import { getAuthMode, isAuthModeExplicit } from './mode';
import { getSessionSecret } from '../oidc/config';
import { getAuthProxySecret, getTrustedProxyIps } from './trust';
import { getGroupsClaim, getGroupsHeader, getOperatorGroups } from './roles';

/** Recommended minimum length of AUTH_PROXY_SECRET. */
const MIN_PROXY_SECRET_LENGTH = 32;

export function checkAuthConfiguration(): void {
  const mode = getAuthMode();
  const rawMode = process.env.AUTH_MODE?.trim();

  if (rawMode && !isAuthModeExplicit()) {
    console.warn(
      `[auth] Unknown AUTH_MODE "${rawMode}" (expected oidc, headers or none): ignored, ` +
        `auto-detected mode is "${mode}".`
    );
  }

  if (mode === 'none') {
    if (isAuthModeExplicit()) {
      console.info(
        '[auth] AUTH_MODE=none: dashboard authentication is disabled. Make sure that only ' +
          'trusted users can reach the dashboard. Host names other than localhost, IP addresses, ' +
          'names without a dot and the host of NEXTAUTH_URL must be listed in DASHBOARD_ALLOWED_HOSTS.'
      );
    } else {
      console.warn(
        [
          '[auth] ********************************************************************',
          '[auth] WARNING: the dashboard runs WITHOUT AUTHENTICATION.',
          '[auth] AUTH_MODE is not set and OIDC is not configured, so anyone who can',
          '[auth] reach the dashboard port can read all alerts and decisions and ban or',
          '[auth] unban any IP or range on every LAPI.',
          '[auth] Configure OIDC (OIDC_ISSUER, OIDC_CLIENT_ID, SESSION_SECRET) or',
          '[auth] AUTH_MODE=headers, or set AUTH_MODE=none to confirm that access to',
          '[auth] the dashboard is restricted by other means.',
          '[auth] Host names other than localhost, IP addresses, names without a dot and',
          '[auth] the host of NEXTAUTH_URL must be listed in DASHBOARD_ALLOWED_HOSTS.',
          '[auth] ********************************************************************',
        ].join('\n')
      );
    }
  }

  if (mode === 'oidc') {
    try {
      // Logs an error (production) or generates a per-process random secret
      // with a warning (development). Generating it here, before the Edge
      // middleware sandbox is created, lets the middleware see it too.
      getSessionSecret();
    } catch {
      // Already logged by getSessionSecret(); requests fail closed.
    }
  }

  if (mode === 'headers') {
    const proxySecret = getAuthProxySecret();
    if (proxySecret === null) {
      const ipNote =
        getTrustedProxyIps().length > 0
          ? ' TRUSTED_PROXY_IPS does not prevent this: such a client can forge X-Forwarded-For.'
          : '';
      console.warn(
        '[auth] AUTH_MODE=headers without AUTH_PROXY_SECRET: any client that can reach the ' +
          'dashboard without going through the authenticating proxy can sign in as anyone by ' +
          `sending Auth-* headers.${ipNote} Set AUTH_PROXY_SECRET and make the proxy send it in ` +
          'the X-Auth-Proxy-Secret header, or make sure that only the proxy can reach the dashboard. ' +
          'Listening on loopback is not enough: a web page opened on that machine can send these ' +
          'headers through DNS rebinding.'
      );
    } else if (proxySecret.length < MIN_PROXY_SECRET_LENGTH) {
      console.warn(
        `[auth] AUTH_PROXY_SECRET is shorter than ${MIN_PROXY_SECRET_LENGTH} characters; ` +
          'use a random value (openssl rand -hex 32).'
      );
    }
  }

  checkRoleConfiguration(mode);
}

/** Log how roles are derived, and warn about AUTH_OPERATOR_GROUPS pitfalls. */
function checkRoleConfiguration(mode: ReturnType<typeof getAuthMode>): void {
  const operatorGroups = getOperatorGroups();
  if (operatorGroups.length === 0) return;

  if (mode === 'none') {
    console.warn(
      '[auth] AUTH_OPERATOR_GROUPS is ignored when authentication is disabled: ' +
        'everyone can ban and unban.'
    );
    return;
  }

  const source =
    mode === 'oidc'
      ? `the "${getGroupsClaim()}" claim (ID token, else userinfo)`
      : `the ${getGroupsHeader()} request header`;
  console.info(
    `[auth] Users in ${operatorGroups.join(', ')} (from ${source}) are operators; ` +
      'other signed-in users are read-only.'
  );
  if (mode === 'headers') {
    console.info(
      `[auth] The authenticating proxy must set or remove the ${getGroupsHeader()} header on ` +
        'every request: a value sent by the client would otherwise grant the operator role.'
    );
  }
}
