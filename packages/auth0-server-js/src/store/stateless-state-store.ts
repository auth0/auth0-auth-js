import type { EncryptedStoreOptions, SessionConfiguration, SessionCookieOptions, StateData } from '../types.js';
import { AbstractSessionStore } from './abstract-session-store.js';
import { getChunkIndex } from './chunked-cookies.js';
import type { CookieHandler, CookieSerializeOptions } from './cookie-handler.js';

/**
 * Session store that keeps the whole session, encrypted, in cookies. It needs no backend storage.
 *
 * @category Session Stores & Cookies
 */
export class StatelessStateStore<TStoreOptions> extends AbstractSessionStore<TStoreOptions> {
  readonly #cookieOptions: SessionCookieOptions | undefined;
  readonly #cookieHandler: CookieHandler<TStoreOptions>;

  /**
   * @param options The session settings and the secret(s) used for encryption.
   * @param cookieHandler Reads and writes cookies for the framework in use.
   */
  constructor(options: SessionConfiguration & EncryptedStoreOptions, cookieHandler: CookieHandler<TStoreOptions>) {
    super(options);

    this.#cookieOptions = options.cookie;
    this.#cookieHandler = cookieHandler;
  }

  /**
   * Saves the session in the encrypted cookie(s), split into chunks when it is large.
   *
   * @param identifier The name of the session cookie.
   * @param stateData The session to save.
   * @param removeIfExists Whether to remove an existing session with the same identifier first.
   * @param options Framework-specific options, for example the request and response objects.
   */
  async set(
    identifier: string,
    stateData: StateData,
    removeIfExists?: boolean,
    options?: TStoreOptions | undefined
  ): Promise<void> {
    const maxAge = this.calculateMaxAge(stateData.internal.createdAt, stateData.sessionExpiresAt);
    const cookieOpts = this.#getCookieOptions({
      maxAge,
    });
    const expiration = Math.floor(Date.now() / 1000 + maxAge);
    const encryptedStateData = await this.encrypt(identifier, stateData, expiration);

    const chunkSize = 3072;
    const chunkCount = Math.ceil(encryptedStateData.length / chunkSize);
    const chunks = [...Array(chunkCount).keys()].map((i) => ({
      value: encryptedStateData.substring(i * chunkSize, (i + 1) * chunkSize),
      name: `${identifier}.${i}`,
    }));

    chunks.forEach((chunk) => {
      this.#cookieHandler.setCookie(chunk.name, chunk.value, cookieOpts, options);
    });

    const existingCookieKeys = this.getCookieKeys(identifier, options);
    const cookieKeysToRemove = existingCookieKeys.filter((key) => !chunks.some((chunk) => chunk.name === key));
    cookieKeysToRemove.forEach((key) => {
      this.#cookieHandler.deleteCookie(key, options, cookieOpts);
    });
  }

  /**
   * Reads the session of the current request.
   *
   * @param identifier The name of the session cookie.
   * @param options Framework-specific options, for example the request and response objects.
   * @returns The session, or `undefined` when there is none or it can't be decrypted.
   */
  async get(identifier: string, options?: TStoreOptions | undefined): Promise<StateData | undefined> {
    const cookieKeys = this.getCookieKeys(identifier, options);
    // A cookie named exactly `identifier` holds an unchunked value, as express-openid-connect writes it.
    // Chunks win when both exist.
    const chunkKeys = cookieKeys.filter((key) => key !== identifier);
    const encryptedStateData = (chunkKeys.length > 0 ? chunkKeys : cookieKeys)
      .map((key) => ({
        index: getChunkIndex(identifier, key) ?? 0,
        value: this.#cookieHandler.getCookie(key, options),
      }))
      .sort((a, b) => a.index - b.index)
      .map((item) => item.value)
      .join('');

    if (encryptedStateData) {
      return await this.decrypt(identifier, encryptedStateData);
    }
  }

  /**
   * Removes the session cookie(s).
   *
   * @param identifier The name of the session cookie.
   * @param options Framework-specific options, for example the request and response objects.
   */
  async delete(identifier: string, options?: TStoreOptions | undefined): Promise<void> {
    const cookieKeys = this.getCookieKeys(identifier, options);
    for (const key of cookieKeys) {
      this.#cookieHandler.deleteCookie(key, options, this.#getCookieOptions());
    }
  }

  /**
   * Not available: a stateless store keeps no sessions on the server, so it can't find the ones to remove.
   *
   * @throws {Error} Always. Use {@link StatefulStateStore} to support Backchannel Logout.
   */
  deleteByLogoutToken(): Promise<void> {
    throw new Error(
      'Backchannel logout is not available when using Stateless Storage. Use Stateful Storage by providing a `sessionStore`'
    );
  }

  private getCookieKeys(identifier: string, options?: TStoreOptions): string[] {
    return Object.keys(this.#cookieHandler.getCookies(options)).filter(
      (key) => key === identifier || getChunkIndex(identifier, key) !== undefined
    );
  }

  #getCookieOptions(partial?: Partial<CookieSerializeOptions>): CookieSerializeOptions {
    return {
      httpOnly: true,
      sameSite: this.#cookieOptions?.sameSite ?? 'lax',
      path: this.#cookieOptions?.path ?? '/',
      secure: this.#cookieOptions?.secure ?? true,
      ...partial,
    };
  }
}
