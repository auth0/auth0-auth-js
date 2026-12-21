import { InvalidConfigurationError } from './../errors.js';
import type { EncryptedStoreOptions, TransactionData } from './../types.js';
import { AbstractTransactionStore } from './abstract-transaction-store.js';
import type { CookieHandler, CookieSerializeOptions } from './cookie-handler.js';
import { GENERATED_STATE_LENGTH, isGeneratedState } from '../utils.js';

/**
 * The default lifetime of a transaction cookie, in seconds.
 */
const TRANSACTION_MAX_AGE = 60 * 60;

/**
 * The most bytes the state-scoped transaction cookies of one `transactionIdentifier` may take together on a
 * request, as `name=value`. With `enableParallelTransactions`, every login start adds one, and abandoned or failed
 * logins leave theirs until they expire, which can push the `Cookie` header past server limits (`431`). One cookie
 * is about 500 to 600 bytes, so this leaves room for about six logins in flight. Same limit as nextjs-auth0.
 */
const MAX_TRANSACTION_COOKIE_BYTES = 3500;

const cookieBytes = (name: string, value: string) => new TextEncoder().encode(`${name}=${value}`).length;

/**
 * An entry that carries its own `expiresAt` (a passkey transaction, which lives only as long as the
 * Auth0 auth session) gets a cookie that expires with it, never later than the configured lifetime.
 */
const getMaxAge = (transactionData: TransactionData, lifetime: number): number => {
  const { expiresAt } = transactionData;

  if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt)) {
    return lifetime;
  }

  // At least one second: a `Max-Age` of 0 would delete the cookie instead of setting it.
  return Math.min(Math.max(Math.ceil(expiresAt - Date.now() / 1000), 1), lifetime);
};

/**
 * Options for the transaction cookie, which holds the encrypted transaction (PKCE code verifier, state)
 * between the login redirect and the callback.
 *
 * @category Configuration
 */
export interface TransactionCookieOptions {
  /**
   * The sameSite attribute of the transaction cookie.
   *
   * Default: `lax`, which lets the cookie arrive on the redirect back from Auth0. Use `none` (with
   * `secure: true`, which the constructor enforces) for `response_mode=form_post`, where Auth0 posts to the callback cross-site.
   * `strict` keeps the cookie off that cross-site redirect, so the callback cannot find the transaction.
   */
  sameSite?: 'strict' | 'lax' | 'none';
  /**
   * The secure attribute of the transaction cookie.
   *
   * Default: not set. Set it to `true` whenever the application is served over HTTPS.
   */
  secure?: boolean;
  /**
   * The path attribute of the transaction cookie.
   *
   * Default: `/`.
   */
  path?: string;
  /**
   * The domain attribute of the transaction cookie.
   *
   * Default: not set, so the cookie applies only to the current host.
   */
  domain?: string;
  /**
   * The lifetime of the transaction cookie, in whole seconds. Also the most an entry with its own `expiresAt` gets.
   *
   * Default: `3600` (1 hour).
   */
  maxAge?: number;
}

/**
 * Options for `CookieTransactionStore`: the encryption secret(s), plus optional transaction cookie attributes.
 *
 * @category Configuration
 */
export interface CookieTransactionStoreOptions extends EncryptedStoreOptions {
  /**
   * Options for the transaction cookie.
   */
  cookie?: TransactionCookieOptions;
}

/**
 * Transaction store that keeps the encrypted transaction data in a cookie, using the given `CookieHandler`.
 *
 * @category Session Stores & Cookies
 */
export class CookieTransactionStore<TStoreOptions> extends AbstractTransactionStore<TStoreOptions> {
  readonly #cookieHandler: CookieHandler<TStoreOptions>;
  readonly #cookieOptions: Omit<CookieSerializeOptions, 'maxAge'>;
  readonly #maxAge: number;

  /**
   * @param options The secret(s) used for encryption, and optional attributes for the transaction cookie.
   * @param cookieHandler Reads and writes cookies for the framework in use.
   */
  constructor(options: CookieTransactionStoreOptions, cookieHandler: CookieHandler<TStoreOptions>) {
    super(options);
    this.#cookieHandler = cookieHandler;

    const cookie = options.cookie;

    // A `Max-Age` of 0 or less would delete the cookie instead of setting it, and cookie serializers
    // (`cookie` 1.x, used by `@fastify/cookie`) reject a fractional one when the response is sent.
    if (cookie?.maxAge !== undefined && !(Number.isInteger(cookie.maxAge) && cookie.maxAge > 0)) {
      throw new InvalidConfigurationError('The transaction cookie maxAge must be a positive whole number of seconds.');
    }

    // Browsers drop a `SameSite=None` cookie that is not `Secure`, which would fail the login only at the callback.
    if (cookie?.sameSite === 'none' && cookie.secure !== true) {
      throw new InvalidConfigurationError("The transaction cookie requires secure: true when sameSite is 'none'.");
    }

    this.#maxAge = cookie?.maxAge ?? TRANSACTION_MAX_AGE;
    this.#cookieOptions = {
      httpOnly: true,
      sameSite: cookie?.sameSite ?? 'lax',
      path: cookie?.path ?? '/',
      ...(cookie?.secure !== undefined && { secure: cookie.secure }),
      ...(cookie?.domain !== undefined && { domain: cookie.domain }),
    };
  }

  /**
   * Writes the transaction to a cookie. An existing cookie with the same name is overwritten, and
   * `removeIfExists` is ignored.
   *
   * @param identifier The cookie name.
   * @param transactionData The transaction to store.
   * @param removeIfExists Ignored: this store always overwrites.
   * @param options Optional options used by the cookie handler.
   */
  async set(
    identifier: string,
    transactionData: TransactionData,
    removeIfExists?: boolean,
    options?: TStoreOptions
  ): Promise<void> {
    const maxAge = getMaxAge(transactionData, this.#maxAge);
    const cookieOpts: CookieSerializeOptions = { ...this.#cookieOptions, maxAge };
    const expiration = Math.floor(Date.now() / 1000 + maxAge);
    const encryptedStateData = await this.encrypt(identifier, transactionData, expiration);

    await this.#evictOldestTransactionCookies(identifier, encryptedStateData, options);
    this.#cookieHandler.setCookie(identifier, encryptedStateData, cookieOpts, options);
  }

  /**
   * With `enableParallelTransactions`, the identifier is `${transactionIdentifier}${state}`. Before such a cookie is
   * written, deletes the oldest cookies of the same `transactionIdentifier` until all of them, the new one included,
   * stay under {@link MAX_TRANSACTION_COOKIE_BYTES}. Other cookies, and the one being written, are never touched.
   * A new cookie that is over the limit on its own is still written, as in nextjs-auth0, and all its siblings
   * are deleted, so the `Cookie` header stays bounded.
   */
  async #evictOldestTransactionCookies(identifier: string, value: string, options?: TStoreOptions): Promise<void> {
    const prefix = identifier.slice(0, -GENERATED_STATE_LENGTH);
    if (!prefix || !isGeneratedState(identifier.slice(prefix.length))) {
      return;
    }

    const siblings = Object.entries(this.#cookieHandler.getCookies(options) ?? {}).filter(
      ([name]) => name !== identifier && name.startsWith(prefix) && isGeneratedState(name.slice(prefix.length))
    );
    const projected = siblings.reduce((sum, [name, v]) => sum + cookieBytes(name, v), cookieBytes(identifier, value));
    if (projected < MAX_TRANSACTION_COOKIE_BYTES) {
      return;
    }

    // Oldest first, by the expiry inside each cookie: they all get the same lifetime, so it orders them by age.
    // A cookie that can't be read (expired, or written with another secret) can't be completed, so it goes first.
    const withExpiry = await Promise.all(
      siblings.map(async ([name, v]) => {
        const data = await this.decrypt<{ exp?: number }>(name, v).catch(() => undefined);
        return { name, bytes: cookieBytes(name, v), exp: typeof data?.exp === 'number' ? data.exp : 0 };
      })
    );
    withExpiry.sort((a, b) => a.exp - b.exp);

    let freed = 0;
    for (const cookie of withExpiry) {
      if (projected - freed < MAX_TRANSACTION_COOKIE_BYTES) {
        break;
      }
      // With the attributes they were set with, or browsers keep cookies set with a custom path or domain.
      this.#cookieHandler.deleteCookie(cookie.name, options, this.#cookieOptions);
      freed += cookie.bytes;
    }
  }

  async get(identifier: string, options?: TStoreOptions): Promise<TransactionData | undefined> {
    const cookieValue = this.#cookieHandler.getCookie(identifier, options);

    if (cookieValue) {
      return await this.decrypt(identifier, cookieValue);
    }
  }

  async delete(identifier: string, options?: TStoreOptions | undefined): Promise<void> {
    // Browsers clear a cookie only when the deletion's attributes match the ones it was set with.
    this.#cookieHandler.deleteCookie(identifier, options, this.#cookieOptions);
  }
}
