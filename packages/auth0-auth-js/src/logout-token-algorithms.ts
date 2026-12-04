/**
 * The algorithm a logout token may be signed with when the authorization server advertises none.
 */
const FALLBACK_LOGOUT_TOKEN_ALGORITHM = 'RS256';

function isSymmetricOrNone(algorithm: string): boolean {
  const upper = algorithm.toUpperCase();

  return upper.startsWith('HS') || upper === 'NONE';
}

/**
 * Validates the `logoutTokenAlgorithms` option.
 *
 * Not set (`undefined`) is valid and gives `undefined`. Otherwise the value must be a non-empty array of
 * algorithm names. Symmetric algorithms (`HS*`) and `none` are rejected, as a logout token is verified with
 * the public keys of the authorization server.
 *
 * @throws {TypeError} If the value is not valid.
 */
export function validateLogoutTokenAlgorithms(value: unknown): string[] | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (!Array.isArray(value) || value.length === 0) {
    throw new TypeError('logoutTokenAlgorithms must be a non-empty array of algorithm names');
  }

  for (const algorithm of value) {
    if (typeof algorithm !== 'string' || algorithm.length === 0) {
      throw new TypeError('each logoutTokenAlgorithms entry must be a non-empty string');
    }

    if (isSymmetricOrNone(algorithm)) {
      throw new TypeError('logoutTokenAlgorithms must not contain symmetric algorithms or "none"');
    }
  }

  return [...value];
}

/**
 * The algorithms a logout token may be signed with, when `logoutTokenAlgorithms` is not set: the asymmetric
 * ones the authorization server advertises in `id_token_signing_alg_values_supported`. `none` and the
 * symmetric `HS*` algorithms are left out, as is anything that is not a string. When nothing is left, or the
 * value is not an array, it is `RS256`.
 */
export function advertisedLogoutTokenAlgorithms(advertised: unknown): string[] {
  const algorithms = Array.isArray(advertised)
    ? advertised.filter((algorithm): algorithm is string => typeof algorithm === 'string' && algorithm.length > 0)
    : [];
  const asymmetric = [...new Set(algorithms.filter((algorithm) => !isSymmetricOrNone(algorithm)))];

  return asymmetric.length > 0 ? asymmetric : [FALLBACK_LOGOUT_TOKEN_ALGORITHM];
}
