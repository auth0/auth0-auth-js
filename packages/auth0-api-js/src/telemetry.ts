// Parallel of the telemetry helpers in the auth0-auth-js package
// (https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/src/telemetry.ts).
// Keep the header shape in step with that file; src/api-client.telemetry.spec.ts compares the two.
import { InvalidConfigurationError } from './errors.js';

/**
 * Identity reported in the `Auth0-Client` telemetry header.
 */
export interface TelemetryData {
  /**
   * Name of the package making the requests, for example a framework wrapper
   * built on top of this SDK.
   */
  name: string;
  /**
   * Version of the package making the requests.
   */
  version: string;
}

/**
 * Controls the `Auth0-Client` telemetry header sent with every request this SDK
 * makes to Auth0 (token endpoint, OIDC discovery and JWKS).
 *
 * - Omit it, or pass `{}` or `{ enabled: true }`, to send the SDK's own name and version.
 * - Pass `{ name, version }` to report a wrapper's identity. Both are required together.
 * - Pass `{ enabled: false }` to send no telemetry header.
 *
 * @category Configuration
 */
export type TelemetryConfig =
  | { enabled: false }
  | ({ enabled?: true } & (TelemetryData | { name?: undefined; version?: undefined }));

/**
 * The decoded value of the `Auth0-Client` header.
 */
export interface TelemetryPayload {
  name: string;
  version: string;
}

/**
 * A validated, frozen telemetry configuration.
 *
 * @internal
 */
export type ResolvedTelemetry =
  | { readonly enabled: false }
  | { readonly enabled: true; readonly payload: Readonly<TelemetryPayload>; readonly headerValue: string };

// These constants are injected at build time via tsup (and vitest in tests).
declare const __AUTH0_API_JS_PACKAGE_NAME__: string;
declare const __AUTH0_API_JS_PACKAGE_VERSION__: string;

/**
 * The name and version of this package, as read from its package.json at build
 * time. Read on demand, not at module load, so importing the source without the
 * build-time `define` does not throw.
 *
 * @internal
 */
export function getPackageIdentity(): { name: string; version: string } {
  return { name: __AUTH0_API_JS_PACKAGE_NAME__, version: __AUTH0_API_JS_PACKAGE_VERSION__ };
}

const INVALID = 'Invalid telemetry configuration';

function requireIdentityField(config: Record<string, unknown>, field: 'name' | 'version'): string {
  const value = config[field];
  if (typeof value !== 'string' || value.trim() === '') {
    throw new InvalidConfigurationError(`${INVALID}: "${field}" must be a non-empty string`);
  }
  return value;
}

/**
 * Base64 of the UTF-8 bytes of `value`. Plain `btoa` throws on characters above
 * U+00FF, so the string is encoded to bytes first. Uses only Web APIs, so it
 * runs unchanged on every supported runtime (Node, Workers, Deno, Bun).
 */
export function encodeBase64Utf8(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/**
 * Validates the `telemetry` option and computes the header value once.
 *
 * The result is a snapshot: later mutation of the caller's object does not
 * change what is sent.
 *
 * @throws {InvalidConfigurationError} When the option has the wrong shape.
 * @internal
 */
export function resolveTelemetryConfig(config?: unknown): ResolvedTelemetry {
  let payload: TelemetryPayload;

  if (config === undefined) {
    payload = getPackageIdentity();
  } else {
    if (typeof config !== 'object' || config === null || Array.isArray(config)) {
      throw new InvalidConfigurationError(`${INVALID}: "telemetry" must be an object`);
    }
    const record = config as Record<string, unknown>;
    const enabled = record.enabled;
    if (enabled !== undefined && typeof enabled !== 'boolean') {
      throw new InvalidConfigurationError(`${INVALID}: "enabled" must be a boolean`);
    }
    if (enabled === false) {
      return Object.freeze({ enabled: false });
    }
    if (record.name === undefined && record.version === undefined) {
      payload = getPackageIdentity();
    } else {
      // Given only one of the two, throw rather than pair it with this package's other value.
      payload = {
        name: requireIdentityField(record, 'name'),
        version: requireIdentityField(record, 'version'),
      };
    }
  }

  return Object.freeze({
    enabled: true,
    payload: Object.freeze(payload),
    headerValue: encodeBase64Utf8(JSON.stringify(payload)),
  });
}

/**
 * Returns a fetch that sets the `Auth0-Client` header and then calls `baseFetch`.
 * Headers from a `Request` input are merged first, then `init.headers`, and the
 * telemetry header is set last so it replaces any caller-supplied value.
 * Returns `baseFetch` itself when telemetry is disabled.
 *
 * The wrapper does no I/O of its own and computes nothing per call that can
 * fail, so a rejection always comes from `baseFetch` (or from invalid caller
 * headers, which `baseFetch` would reject too).
 *
 * @internal
 */
export function createTelemetryFetch(baseFetch: typeof fetch, telemetry: ResolvedTelemetry): typeof fetch {
  if (!telemetry.enabled) {
    return baseFetch;
  }

  const headerValue = telemetry.headerValue;

  return async (input: RequestInfo | URL, init?: RequestInit) => {
    const headers = input instanceof Request ? new Headers(input.headers) : new Headers();

    if (init?.headers) {
      new Headers(init.headers).forEach((value, key) => {
        headers.set(key, value);
      });
    }

    headers.set('Auth0-Client', headerValue);

    return baseFetch(input, { ...init, headers });
  };
}
