import { DomainValidationError } from './errors.js';

/**
 * Where the authorization server lives, as derived from the `domain` option.
 *
 * @internal
 */
export interface AuthorizationServer {
  /** Scheme, host and port, with no trailing slash. Base for the Auth0 endpoints (`/v2/logout`, `/mfa`, ...). */
  baseUrl: string;
  /** The issuer identifier, used for OIDC discovery. */
  issuer: URL;
  /** Key for the discovery cache. */
  cacheKey: string;
}

const SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;

/**
 * Resolves the authorization server from the `domain` option.
 *
 * - Surrounding whitespace is trimmed first.
 * - A bare host (`example.auth0.com`, `localhost:3000`) is used as today: `https://${domain}`.
 * - A URL (`https://example.auth0.com`, `https://myorg.okta.com/oauth2/default`) keeps its scheme, host,
 *   port and path. A root issuer gets a trailing slash; a path issuer is kept as given, because the issuer
 *   in the discovery document is compared with it exactly.
 * - `http` is accepted only with `allowInsecureRequests`.
 * - Both forms go through the same checks: no query, fragment or credentials, and no `/.well-known/`
 *   segment (the issuer is expected, not its metadata URL).
 *
 * @throws {DomainValidationError} For a value that is not a string or cannot be parsed, a URL with another scheme,
 *   `http` without `allowInsecureRequests`, a query, a fragment, credentials, or a `/.well-known/` metadata URL.
 * @internal
 */
export function resolveAuthorizationServer(domain: string, allowInsecureRequests = false): AuthorizationServer {
  if (typeof domain !== 'string') {
    throw new DomainValidationError('domain must be a string.');
  }
  domain = domain.trim();
  const bare = !SCHEME.test(domain);

  let url: URL;
  try {
    url = new URL(bare ? `https://${domain}` : domain);
  } catch {
    throw new DomainValidationError(bare ? 'domain is not a valid host or URL.' : 'domain is not a valid URL.');
  }

  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new DomainValidationError('domain must use https.');
  }
  if (url.protocol === 'http:' && !allowInsecureRequests) {
    throw new DomainValidationError('domain uses http, which requires allowInsecureRequests.');
  }
  // The raw check also catches an empty `?` or `#`, which `URL` drops but the bare-host baseUrl would keep.
  if (url.search || url.hash || /[?#]/.test(domain)) {
    throw new DomainValidationError('domain cannot contain a query or a fragment.');
  }
  if (url.username || url.password) {
    throw new DomainValidationError('domain cannot contain credentials.');
  }
  // openid-client fetches such a URL as is and skips the issuer check.
  if (url.href.includes('/.well-known/')) {
    throw new DomainValidationError(
      'domain must be the issuer, not a /.well-known/ metadata URL. Use the issuer (for example https://myorg.okta.com/oauth2/default).'
    );
  }

  if (bare) {
    return { baseUrl: `https://${domain}`, issuer: url, cacheKey: domain.toLowerCase() };
  }
  const issuer = new URL(url.pathname === '/' ? `${url.origin}/` : `${url.origin}${url.pathname}`);
  return { baseUrl: url.origin, issuer, cacheKey: issuer.href };
}
