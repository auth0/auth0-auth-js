/**
 * Options for serializing cookies.
 * These options are used when setting cookies in the store.
 *
 * @category Session Stores & Cookies
 */
export interface CookieSerializeOptions {
  /** The `Domain` attribute of the cookie. */
  domain?: string;
  /** The `Expires` attribute of the cookie, as a date. */
  expires?: Date;
  /** Whether the cookie is `HttpOnly`, which hides it from client-side scripts. */
  httpOnly?: boolean;
  /**
   * MaxAge value of the cookie in seconds.
   *
   * Note for implementors of {@link CookieHandler}: this value is always in seconds.
   * Some frameworks (e.g. Express) expect `maxAge` in milliseconds, so you may need to convert
   * before passing it to the underlying framework (e.g. `maxAge * 1000`).
   */
  maxAge?: number;
  /** The `Path` attribute of the cookie. */
  path?: string;
  /** Whether the cookie is `Secure`, which sends it only over HTTPS. */
  secure?: boolean;
  /** The `SameSite` attribute of the cookie. */
  sameSite?: "lax" | "strict" | "none";
  /** Whether the cookie is `Partitioned`, which keys it by the top-level site (CHIPS). */
  partitioned?: boolean;
  /** The `Priority` attribute of the cookie, a hint for browsers that evict cookies. */
  priority?: "low" | "medium" | "high";
}

/**
 * Interface for handling cookies in a store.
 * Implementations of this interface should handle the specifics of cookie management in a framework-specific way.
 *
 * An implementation must let a read see the writes made earlier in the same request. A cookie that is set only
 * reaches the browser when the response is sent, but later calls in the same request read the session that earlier
 * calls saved (for example, a second `getAccessToken()` call, or a logout). The stores also read the cookies right
 * after writing them, for example to remove leftover chunks. If a handler only returns the cookies the browser sent,
 * those reads see stale data: a refresh token that was already exchanged can be sent again, or leftover chunks can
 * make the session unreadable.
 *
 * @category Session Stores & Cookies
 */
export interface CookieHandler<TStoreOptions> {
  /**
   * Set a cookie using the framework specific integration.
   *
   * Besides writing the cookie to the response, the value must be returned by {@link CookieHandler.getCookie} and
   * included in {@link CookieHandler.getCookies} for the rest of the same request.
   * @param name The name of the cookie to set.
   * @param value The value of the cookie to set.
   * @param options The options for serializing the cookie.
   * @param storeOptions The options for the store, which may include framework-specific configurations.
   */
  setCookie: (
    name: string,
    value: string,
    options?: CookieSerializeOptions,
    storeOptions?: TStoreOptions,
  ) => void;

  /**
   * Get a cookie using the framework specific integration.
   *
   * Must return the value written by an earlier {@link CookieHandler.setCookie} in the same request, and `undefined`
   * after {@link CookieHandler.deleteCookie}, not only the cookies the browser sent.
   * @param name The name of the cookie to retrieve.
   * @param storeOptions The options for the store, which may include framework-specific configurations.
   * @returns The value of the cookie if it exists, or undefined if it does not.
   */
  getCookie: (name: string, storeOptions?: TStoreOptions) => string | undefined;

  /**
   * Get all cookies using the framework specific integration.
   *
   * Must include the cookies written by {@link CookieHandler.setCookie} earlier in the same request and leave out the
   * ones removed by {@link CookieHandler.deleteCookie}.
   * @param storeOptions The options for the store, which may include framework-specific configurations.
   * @returns An object containing all cookies as key-value pairs.
   */
  getCookies: (storeOptions?: TStoreOptions) => Record<string, string>;

  /**
   * Delete a cookie using the framework specific integration.
   *
   * Besides clearing the cookie on the response, it must no longer be returned by {@link CookieHandler.getCookie} or
   * {@link CookieHandler.getCookies} for the rest of the same request.
   * @param name The name of the cookie to delete.
   * @param storeOptions The options for the store, which may include framework-specific configurations.
   * @param options The options for serializing the cookie.
   */
  deleteCookie: (name: string, storeOptions?: TStoreOptions, options?: CookieSerializeOptions) => void;
}