import type { LogoutTokenClaims, StateData, StateStore } from '../types.js';

/**
 * A {@link StateStore} that never writes the raw ID token: it hands the store a copy of the state without `idToken`.
 * Everything else, and every read, goes through unchanged, so a session that was saved with an ID token before it was
 * turned on keeps it until its next write.
 *
 * Used by `ServerClient` when `persistIdToken` is `false`. Wrapping the store, instead of leaving the token out where
 * each flow builds its state, covers every write, including those of the MFA and passkey clients, which are given this store.
 */
export class IdTokenOmittingStateStore<TStoreOptions = unknown> implements StateStore<TStoreOptions> {
  readonly #store: StateStore<TStoreOptions>;

  constructor(store: StateStore<TStoreOptions>) {
    this.#store = store;
  }

  set(identifier: string, state: StateData, removeIfExists?: boolean, options?: TStoreOptions): Promise<void> {
    return this.#store.set(identifier, { ...state, idToken: undefined }, removeIfExists, options);
  }

  get(identifier: string, options?: TStoreOptions): Promise<StateData | undefined> {
    return this.#store.get(identifier, options);
  }

  delete(identifier: string, options?: TStoreOptions): Promise<void> {
    return this.#store.delete(identifier, options);
  }

  deleteByLogoutToken(claims: LogoutTokenClaims, options?: TStoreOptions): Promise<void> {
    return this.#store.deleteByLogoutToken(claims, options);
  }
}
