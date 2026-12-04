/**
 * The algorithms a logout token may be signed with when `logoutTokenAlgorithms` is not set.
 */
const DEFAULT_LOGOUT_TOKEN_ALGORITHMS = ['RS256'];

/**
 * Validates the `logoutTokenAlgorithms` option and returns the algorithms to allow.
 *
 * Not set (`undefined`) gives `['RS256']`. Otherwise the value must be a non-empty array of algorithm
 * names. Symmetric algorithms (`HS*`) and `none` are rejected, as a logout token is verified with the
 * public keys of the authorization server.
 *
 * @throws {TypeError} If the value is not valid.
 */
export function resolveLogoutTokenAlgorithms(value: unknown): string[] {
  if (value === undefined) {
    return [...DEFAULT_LOGOUT_TOKEN_ALGORITHMS];
  }

  if (!Array.isArray(value) || value.length === 0) {
    throw new TypeError('logoutTokenAlgorithms must be a non-empty array of algorithm names');
  }

  for (const algorithm of value) {
    if (typeof algorithm !== 'string' || algorithm.length === 0) {
      throw new TypeError('each logoutTokenAlgorithms entry must be a non-empty string');
    }

    const upper = algorithm.toUpperCase();
    if (upper.startsWith('HS') || upper === 'NONE') {
      throw new TypeError('logoutTokenAlgorithms must not contain symmetric algorithms or "none"');
    }
  }

  return [...value];
}
