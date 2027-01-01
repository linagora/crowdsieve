/**
 * DNS rebinding defence for a dashboard without authentication.
 *
 * In 'none' mode only the network protects the dashboard. A web page can get
 * around that by rebinding its own domain name to the dashboard's address:
 * the browser then treats its requests as same-origin, so the CSRF check
 * (lib/auth/csrf.ts) lets them through. They still carry the page's domain
 * in `Host`, so the middleware only answers the names accepted here.
 *
 * Names that a remote attacker cannot rebind are always accepted:
 *   - IP addresses, which involve no DNS lookup;
 *   - `localhost` and `*.localhost`;
 *   - names without a dot (Docker or Kubernetes service names), which do not
 *     exist in the public DNS.
 * Other names must come from NEXTAUTH_URL or DASHBOARD_ALLOWED_HOSTS. Ports
 * are ignored.
 *
 * OIDC mode does not need this: a rebound page does not get the session
 * cookie. Headers mode needs AUTH_PROXY_SECRET: without it, a rebound page that
 * reaches the dashboard directly can send `Auth-Sub` itself. Host names are not
 * checked there, which would lock out existing proxy setups; a warning is
 * logged at startup (lib/auth/startup.ts).
 *
 * This module must remain Edge-Runtime-compatible.
 */

/** Lowercase host name without port nor trailing dot, or null if invalid. */
function parseHostname(value: string): string | null {
  const host = value.trim();
  if (host.length === 0 || /[\s/\\@?#]/.test(host)) return null;
  try {
    return new URL(`http://${host}`).hostname.replace(/\.$/, '') || null;
  } catch {
    return null;
  }
}

/**
 * Names configured in NEXTAUTH_URL and DASHBOARD_ALLOWED_HOSTS (separated by
 * commas). An entry may be a name, a URL, `*.example.com` for the subdomains
 * of example.com, or `*` to accept any name. Wildcards are kept as written.
 */
function getConfiguredHosts(): string[] {
  const entries = (process.env.DASHBOARD_ALLOWED_HOSTS ?? '').split(',');
  entries.push(process.env.NEXTAUTH_URL ?? '');

  const hosts: string[] = [];
  for (const entry of entries) {
    const host = entry
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '');
    if (host === '*') {
      hosts.push(host);
      continue;
    }
    const wildcard = host.startsWith('*.');
    const name = parseHostname(wildcard ? host.slice(2) : host);
    if (name) hosts.push(wildcard ? `*.${name}` : name);
  }
  return hosts;
}

function isHostnameAllowed(name: string, configured: string[]): boolean {
  if (name.startsWith('[') || /^\d+(\.\d+){3}$/.test(name)) return true;
  if (!name.includes('.') || name.endsWith('.localhost')) return true;
  return configured.some((host) =>
    host.startsWith('*.') ? name.endsWith(host.slice(1)) : host === name
  );
}

/**
 * Return the first host name of the request that is not accepted, or null
 * when the request may proceed. X-Forwarded-Host is checked too: it holds the
 * name used by the browser when a reverse proxy rewrites `Host`.
 */
export function findUntrustedHost(headers: Headers): string | null {
  const configured = getConfiguredHosts();
  if (configured.includes('*')) return null;

  const values = [headers.get('host'), ...(headers.get('x-forwarded-host') ?? '').split(',')];
  for (const value of values) {
    // No Host at all (HTTP/1.0): not a browser.
    if (!value || value.trim().length === 0) continue;
    const name = parseHostname(value);
    if (name === null || !isHostnameAllowed(name, configured)) return value.trim();
  }
  return null;
}

/** Message of the 403 response and of the log. */
export const UNTRUSTED_HOST_ERROR =
  'Forbidden: unknown host name. The dashboard runs without authentication and only accepts ' +
  'known host names: add this one to DASHBOARD_ALLOWED_HOSTS, or open the dashboard by IP address.';

const MAX_LOGGED_HOSTS = 50;
const loggedHosts = new Set<string>();

/** Log a rejected host name, once per name and for a limited number of names. */
export function logUntrustedHost(host: string): void {
  const name = host.slice(0, 255);
  if (loggedHosts.has(name) || loggedHosts.size >= MAX_LOGGED_HOSTS) return;
  loggedHosts.add(name);
  console.warn(
    `[auth] Request for host ${JSON.stringify(name)} rejected (possible DNS rebinding). If this ` +
      'is a legitimate name of the dashboard, add it to DASHBOARD_ALLOWED_HOSTS.'
  );
}
