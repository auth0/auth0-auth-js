import { ResponseBodyError, WWWAuthenticateChallengeError, type DPoPHandle, type IDToken } from 'openid-client';
import { OrganizationValidationError } from './errors.js';

/**
 * Returns a snapshot of `source` headers with `Set-Cookie` removed.
 *
 * Prevents session cookies from appearing on thrown error objects, which
 * callers might inadvertently log or serialize. All other headers are
 * preserved so callers can read diagnostic values (e.g. `Retry-After`,
 * `x-ratelimit-*`, `cf-ray`).
 *
 * @internal
 */
export function filterSensitiveHeaders(source: Headers): Headers {
  try {
    const filtered = new Headers(source);
    filtered.delete('set-cookie');
    return filtered;
  } catch {
    return new Headers();
  }
}

/**
 * Reads HTTP metadata from an oauth4webapi / openid-client error and attaches
 * `statusCode` and filtered `headers` to the SDK error being constructed.
 *
 * oauth4webapi's `ResponseBodyError` and `WWWAuthenticateChallengeError` carry a
 * `response: Response` field directly on the thrown value. Reading from the error
 * first ensures `statusCode` always reflects the response that caused *this* error,
 * not a stale captured response from a previous poll.
 *
 * Falls back to the `captured` response argument when the error carries no `.response`
 * (e.g. a network-layer rejection before any HTTP exchange).
 *
 * Safe to call inside a catch block: all header operations are guarded by
 * `filterSensitiveHeaders`, which never throws.
 *
 * @internal
 */
export function attachHttpMetadata(
  err: { statusCode?: number; headers?: Headers },
  e: unknown,
  captured?: Response
): void {
  const errObj = typeof e === 'object' && e !== null ? (e as Record<string, unknown>) : undefined;
  const res: Response | undefined = (errObj?.response as Response | undefined) ?? captured;
  const status: number | undefined =
    typeof errObj?.status === 'number' ? (errObj.status as number) : res?.status;
  if (typeof status === 'number') err.statusCode = status;
  if (res?.headers) {
    err.headers = filterSensitiveHeaders(res.headers);
  }
}

/**
 * Helper function that removes properties from an object when the value is undefined or null.
 * @returns The object, without the properties whose values are undefined or null.
 */
export function stripNullishProperties<T extends object>(value: T): Partial<T> {
  return Object.entries(value)
    .filter(([, value]) => value !== undefined && value !== null)
    .reduce((acc, curr) => ({ ...acc, [curr[0]]: curr[1] }), {});
}

/**
 * Asserts that a requested organization is a usable (non-blank) value.
 *
 * This is an input-shape check, intended to run before the token request so that
 * malformed input fails fast — consistent with the other up-front option checks
 * (e.g. subject-token validation) rather than only after a network round-trip.
 *
 * @throws {OrganizationValidationError} when `organization` is blank or whitespace-only.
 */
export function assertValidOrganization(organization: string): void {
  if (!organization.trim()) {
    throw new OrganizationValidationError('organization must not be blank');
  }
}

/**
 * Validates the organization claim in an ID token against the requested organization.
 * - an `org_`-prefixed value is matched exactly (case-sensitive) against `org_id`;
 * - any other value is matched case-insensitively against `org_name`.
 *
 * Validation only applies when an ID token was returned. If no ID token is present
 * (`claims` is undefined) there is nothing to validate and the function is a no-op —
 * for example, token-exchange flows that return only an access token. When an ID token
 * is present, a missing or mismatched organization claim throws.
 *
 * Assumes `organization` has already passed {@link assertValidOrganization}.
 *
 * @throws {OrganizationValidationError} when an ID token is present and its
 * organization claim is missing or does not match.
 */
export function validateOrganizationClaim(claims: IDToken | undefined, organization: string): void {
  if (!claims) {
    return;
  }

  const org = organization.trim();

  if (org.startsWith('org_')) {
    const actual = claims.org_id;
    if (typeof actual !== 'string') {
      throw new OrganizationValidationError('Organization Id (org_id) claim must be a string present in the ID token');
    }
    if (actual !== org) {
      throw new OrganizationValidationError(
        `Organization Id (org_id) claim value mismatch in the ID token; expected "${org}", found "${actual}"`
      );
    }
  } else {
    const actual = claims.org_name;
    if (typeof actual !== 'string') {
      throw new OrganizationValidationError(
        'Organization Name (org_name) claim must be a string present in the ID token'
      );
    }
    if (actual.toLowerCase() !== org.toLowerCase()) {
      throw new OrganizationValidationError(
        `Organization Name (org_name) claim value mismatch in the ID token; expected "${org}", found "${actual}"`
      );
    }
  }
}

/**
 * Runs a grant and, when it carried a DPoP proof and the server answered `use_dpop_nonce`, runs it once more
 * on the same handle, which now holds the server's nonce (RFC 9449 section 8). `openid-client` retries in its
 * dedicated grant functions but not in `genericGrantRequest`. Any other error, or a second nonce error, is thrown.
 *
 * @internal
 */
export async function withDPoPNonceRetry<T>(
  dpopOption: { DPoP?: DPoPHandle },
  grant: (dpopOption: { DPoP?: DPoPHandle }) => Promise<T>
): Promise<T> {
  try {
    return await grant(dpopOption);
  } catch (e) {
    if (dpopOption.DPoP && isDPoPNonceError(e)) {
      return grant(dpopOption);
    }
    throw e;
  }
}

function isDPoPNonceError(e: unknown): boolean {
  if (e instanceof ResponseBodyError) {
    return e.error === 'use_dpop_nonce';
  }
  if (e instanceof WWWAuthenticateChallengeError) {
    const [challenge, ...others] = e.cause;
    return others.length === 0 && challenge?.scheme === 'dpop' && challenge.parameters.error === 'use_dpop_nonce';
  }
  return false;
}
