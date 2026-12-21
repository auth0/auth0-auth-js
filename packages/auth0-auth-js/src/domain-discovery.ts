import { LruCache } from './lru-cache.js';
import { createTelemetryFetch, type TelemetryConfig } from './telemetry.js';
import { HTTP_TIMEOUT_MESSAGE, createTimeoutFetch, isValidHttpTimeout } from './request-fetch.js';

const cache = new LruCache<string, boolean>(1000, 60_000);

/**
 * Options for {@link isFederatedDomain}.
 *
 * @category Utilities
 */
export interface IsFederatedDomainOptions {
  /** A custom Fetch implementation to use for the WebFinger request. */
  customFetch?: typeof fetch;
  /**
   * Telemetry configuration. Telemetry is off unless this object is supplied.
   * When supplied, the Auth0-Client header is sent unless `enabled` is `false`.
   */
  telemetry?: TelemetryConfig;
  /**
   * Optional time limit for the WebFinger request, in milliseconds. A request that takes longer is aborted
   * and the function returns `false`, as for any other network error. Not set: no limit. Must be a positive
   * integer; any other value throws a `TypeError`. On runtimes without `AbortSignal.any` (Node before 18.17 or 20.3), the
   * limit covers the time until the response headers arrive, not reading the body.
   */
  httpTimeout?: number;
}

/**
 * Checks whether an email domain is managed for enterprise SSO on the given Auth0 tenant
 * by calling the WebFinger endpoint.
 *
 * This is a routing hint, not a security control. Always validate the returned ID token
 * and `org_id` claim after the Auth0 callback.
 *
 * @param auth0Domain - The Auth0 tenant domain (e.g. `'your-tenant.auth0.com'`). A bare
 *   hostname is canonical — any `https://` or `http://` scheme prefix is stripped automatically.
 * @param emailDomain - The email domain to check (e.g. `'acmecorp.com'`)
 * @param options - Optional customFetch, telemetry configuration and httpTimeout
 * @returns `true` if the domain is federated, `false` otherwise.
 * @throws {TypeError} If `httpTimeout` is set and invalid. Never throws for a network or HTTP failure.
 *
 * @category Utilities
 */
export async function isFederatedDomain(
  auth0Domain: string,
  emailDomain: string,
  options?: IsFederatedDomainOptions
): Promise<boolean> {
  const normalizedDomain = emailDomain.toLowerCase();
  const bareAuth0Domain = auth0Domain.replace(/^https?:\/\//, '');
  const key = `${bareAuth0Domain}|${normalizedDomain}`;

  // Checked before the cache, so a bad value always throws, and before the `try`, whose catch would
  // otherwise turn it into a silent `false`.
  if (options?.httpTimeout !== undefined && !isValidHttpTimeout(options.httpTimeout)) {
    throw new TypeError(HTTP_TIMEOUT_MESSAGE);
  }

  const cached = cache.get(key);
  if (cached !== undefined) return cached;

  try {
    const url = new URL(`https://${bareAuth0Domain}/.well-known/webfinger`);
    url.searchParams.set('resource', `urn:auth0:discovery:domain:${normalizedDomain}`);
    url.searchParams.set('rel', 'http://openid.net/specs/connect/1.0/issuer');

    let fetchFn: typeof fetch = options?.customFetch ?? globalThis.fetch;
    if (options?.telemetry && options.telemetry.enabled !== false) {
      fetchFn = createTelemetryFetch(fetchFn, options.telemetry);
    }
    if (options?.httpTimeout !== undefined) {
      fetchFn = createTimeoutFetch(fetchFn, options.httpTimeout);
    }
    const res = await fetchFn(url.toString());

    if (res.ok) {
      cache.set(key, true);
      return true;
    }

    if (res.status === 404) {
      cache.set(key, false, 15_000);  // shorter TTL for newly-configured domains to appear quickly
      return false;
    }

    if (res.status === 429) {
      console.warn('[Auth0] isFederatedDomain: rate limit hit (429)');
      return false;
    }

    // 403 (endpoint disabled) or other non-ok status
    return false;
  } catch {
    // Network error / 5xx
    return false;
  }
}
