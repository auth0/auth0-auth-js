import type {
  EncryptedStoreOptions,
  LogoutTokenClaims,
  SessionConfiguration,
  SessionCookieOptions,
  SessionStore,
  StateData,
} from '../types.js';
import { AbstractSessionStore } from './abstract-session-store.js';
import type { CookieHandler, CookieSerializeOptions } from './cookie-handler.js';

/**
 * Options for {@link StatefulStateStore}.
 *
 * @category Session Stores & Cookies
 */
export interface StatefulStateStoreOptions<TStoreOptions> extends EncryptedStoreOptions {
  /** The store that keeps the sessions, for example one backed by a database or Redis. */
  store: SessionStore<TStoreOptions>;
}

const generateId = () => {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
};

/**
 * Session store that keeps the session in a store you provide, such as a database or Redis. Only an encrypted
 * session identifier travels in the cookie.
 *
 * @category Session Stores & Cookies
 */
export class StatefulStateStore<TStoreOptions> extends AbstractSessionStore<TStoreOptions> {
  readonly #store: SessionStore<TStoreOptions>;
  readonly #cookieOptions: SessionCookieOptions | undefined;
  readonly #cookieHandler: CookieHandler<TStoreOptions>;

  /**
   * @param options The session store, the session settings and the secret(s) used for encryption.
   * @param cookieHandler Reads and writes cookies for the framework in use.
   */
  constructor(
    options: StatefulStateStoreOptions<TStoreOptions> & SessionConfiguration,
    cookieHandler: CookieHandler<TStoreOptions>
  ) {
    super(options);

    this.#store = options.store;
    this.#cookieOptions = options.cookie;
    this.#cookieHandler = cookieHandler;
  }

  /**
   * Saves the session in the session store and sets a cookie with the encrypted session identifier.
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
    let sessionId = await this.getSessionId(identifier, options);
    const isExistingSession = !!sessionId && !removeIfExists;

    // if this is a new session created by a new login we need to remove the old session
    // from the store and regenerate the session ID to prevent session fixation.
    if (sessionId && removeIfExists) {
      await this.#store.delete(sessionId);
      sessionId = generateId();
    }

    sessionId ??= generateId();

    const maxAge = this.calculateMaxAge(stateData.internal.createdAt, stateData.sessionExpiresAt);
    const cookieOpts = this.#getCookieOptions({
      maxAge,
    });
    const expiration = Date.now() / 1000 + maxAge;
    const encryptedStateData = await this.encrypt<{ id: string }>(
      identifier,
      {
        id: sessionId,
      },
      expiration
    );

    if (isExistingSession && typeof this.#store.update === 'function') {
      const updated = await this.#store.update(sessionId, stateData);
      if (!updated) {
        return;
      }
    } else if (isExistingSession) {
      // No atomic update(): skip the write if the row is already gone, so a logout that came first is not undone.
      // A logout between this read and the write below can still be undone; only update() closes that gap.
      const existing = await this.#store.get(sessionId);
      if (!existing) {
        return;
      }
      await this.#store.set(sessionId, stateData);
    } else {
      await this.#store.set(sessionId, stateData);
    }

    this.#cookieHandler.setCookie(identifier, encryptedStateData, cookieOpts, options);
  }

  /**
   * Reads the session of the current request.
   *
   * @param identifier The name of the session cookie.
   * @param options Framework-specific options, for example the request and response objects.
   * @returns The session, or `undefined` when there is none or it can't be decrypted.
   */
  async get(identifier: string, options?: TStoreOptions | undefined): Promise<StateData | undefined> {
    const sessionId = await this.getSessionId(identifier, options);

    if (sessionId) {
      const stateData = await this.#store.get(sessionId);

      // If we have a session cookie, but no `stateData`, we should remove the cookie.
      if (!stateData) {
        this.#cookieHandler.deleteCookie(identifier, options, this.#getCookieOptions());
      }

      return stateData;
    }
  }

  /**
   * Removes the session from the session store and its cookie.
   *
   * @param identifier The name of the session cookie.
   * @param options Framework-specific options, for example the request and response objects.
   */
  async delete(identifier: string, options?: TStoreOptions | undefined): Promise<void> {
    const sessionId = await this.getSessionId(identifier, options);

    if (sessionId) {
      await this.#store.delete(sessionId);
    }

    this.#cookieHandler.deleteCookie(identifier, options, this.#getCookieOptions());
  }

  private async getSessionId(identifier: string, options?: TStoreOptions) {
    const cookieValue = this.#cookieHandler.getCookie(identifier, options);
    if (cookieValue) {
      const sessionCookie = await this.decrypt<{ id: string }>(identifier, cookieValue);
      
      if (sessionCookie) {
        return sessionCookie.id;
      }
    }
  }

  /**
   * Removes the sessions that match the claims of a Backchannel Logout token, by asking the session store.
   *
   * @param claims The `sub`, `sid` and `iss` claims of the logout token.
   * @param options Framework-specific options, for example the request and response objects.
   */
  deleteByLogoutToken(claims: LogoutTokenClaims, options?: TStoreOptions | undefined): Promise<void> {
    return this.#store.deleteByLogoutToken(claims, options);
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
