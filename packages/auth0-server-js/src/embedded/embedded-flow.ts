import { EmbeddedAuthorizeError } from '@auth0/auth0-auth-js';
import type { NextAction } from '@auth0/auth0-auth-js';
import { TransactionSlot } from '../store/transaction-slot.js';
import type { StoreIdentifier, TransactionSlotEntry } from '../store/transaction-slot.js';
import type { TransactionData, TransactionStore } from '../types.js';

/**
 * How long Auth0 keeps an `auth_session`, in seconds. The flow is kept no longer than that.
 *
 * @internal
 */
export const EMBEDDED_FLOW_LIFETIME = 15 * 60;

/**
 * The most characters of the serialized flow one stored entry carries. A cookie holds 4096 bytes
 * (name and value), and the encrypted entry is about 1.4 times the size of its text plus a header of
 * about 250 bytes, so this keeps every cookie near 3 KB.
 */
const PART_LENGTH = 2000;

/**
 * The first entry also carries the domain, the code verifier and the bookkeeping, so it holds less.
 */
const HEAD_LENGTH = 1500;

/**
 * The most entries one flow takes. With the sizes above this holds an `auth_session` of about 12 KB,
 * which is far more than Auth0 sends (about 4 KB).
 */
const MAX_PARTS = 8;

/**
 * The state of an embedded login in progress, as `embedded.*` methods use it.
 *
 * @internal
 */
export interface EmbeddedFlow {
  /**
   * The latest Auth0 `auth_session`. The SDK never hands it to the application or the browser.
   */
  authSession: string;
  /**
   * What the user can do now, so `getNext()` can show it again after a page reload.
   */
  next: NextAction[];
  /**
   * The Auth0 domain that issued the `auth_session`. Every later call and the token exchange go there.
   */
  domain: string;
  /**
   * The PKCE verifier that goes with the challenge sent at the start.
   */
  codeVerifier: string;
  /**
   * The `audience` of the login, which keys the token set in the session.
   */
  audience?: string;
  /**
   * Unix timestamp (seconds) after which the flow can no longer be used.
   */
  expiresAt: number;
}

/**
 * @internal
 * A flow that was read from the store, and the number of entries it takes there.
 */
export interface StoredEmbeddedFlow extends EmbeddedFlow {
  parts: number;
}

/**
 * The first entry of a stored flow.
 */
interface HeadEntry extends TransactionSlotEntry {
  /** Ties the entries of one flow together, so entries of two flows cannot be mixed. */
  flowId: string;
  domain: string;
  codeVerifier: string;
  audience?: string;
  /** How many characters at the start of the serialized flow are the `auth_session`. */
  authSessionLength: number;
  /** How many entries the flow takes, this one included. */
  parts: number;
  /** The first characters of the serialized flow. */
  data: string;
}

/**
 * The second and later entries of a stored flow.
 */
interface PartEntry extends TransactionSlotEntry {
  flowId: string;
  data: string;
}

const isNonEmptyString = (value: unknown): value is string => typeof value === 'string' && value.length > 0;

const isFiniteNumber = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value);

const isHeadEntry = (data: TransactionData): data is HeadEntry =>
  isNonEmptyString(data.flowId) &&
  isNonEmptyString(data.domain) &&
  isNonEmptyString(data.codeVerifier) &&
  (data.audience === undefined || typeof data.audience === 'string') &&
  isFiniteNumber(data.expiresAt) &&
  Number.isInteger(data.authSessionLength) &&
  (data.authSessionLength as number) > 0 &&
  Number.isInteger(data.parts) &&
  (data.parts as number) >= 1 &&
  (data.parts as number) <= MAX_PARTS &&
  typeof data.data === 'string';

const isPartEntry = (data: TransactionData): data is PartEntry =>
  isNonEmptyString(data.flowId) && isFiniteNumber(data.expiresAt) && typeof data.data === 'string';

const isNextAction = (value: unknown): value is NextAction =>
  typeof value === 'object' && value !== null && typeof (value as { action?: unknown }).action === 'string';

/**
 * Reads the `next` list back. The entry is encrypted and authenticated, so this only guards against a
 * value that is not what the SDK wrote.
 */
const parseNext = (json: string): NextAction[] | undefined => {
  try {
    const next: unknown = JSON.parse(json);

    return Array.isArray(next) && next.every(isNextAction) ? next : undefined;
  } catch {
    return;
  }
};

/**
 * @internal
 * Options for constructing an {@link EmbeddedFlowStore}.
 */
export interface EmbeddedFlowStoreOptions<TStoreOptions> {
  store: TransactionStore<TStoreOptions>;
  identifier: StoreIdentifier;
  /**
   * The identifiers of the SDK's other stores, which this flow's identifier must not collide with. See
   * {@link TransactionSlot}.
   */
  otherIdentifiers: StoreIdentifier[];
}

/**
 * @internal
 * Keeps the embedded login in progress in the Transaction Store, from the request that starts it to the
 * request that finishes it.
 *
 * The `auth_session` Auth0 returns is about 4 KB. Encrypted, one entry would not fit in a cookie, so the
 * flow is stored as several entries: the first under the identifier itself, and the others under
 * `${identifier}.1`, `${identifier}.2`, and so on. Every entry is encrypted and bound to its own identifier,
 * and carries the same `flowId`, so entries of two flows cannot be combined. A flow whose entries are not
 * all there is treated as no flow.
 *
 * Every read goes through a {@link TransactionSlot}, so it only returns a well-formed entry that has not
 * expired.
 */
export class EmbeddedFlowStore<TStoreOptions = unknown> {
  readonly #head: TransactionSlot<HeadEntry, TStoreOptions>;
  /** The slots of the second and later entries: `#tails[0]` is `${identifier}.1`. */
  readonly #tails: TransactionSlot<PartEntry, TStoreOptions>[] = [];

  constructor(options: EmbeddedFlowStoreOptions<TStoreOptions>) {
    const { store, identifier, otherIdentifiers } = options;

    this.#head = new TransactionSlot({ store, identifier, otherIdentifiers, isEntry: isHeadEntry });

    // The first entry is the head, under the flow's identifier. The others add `.${index}`.
    for (let index = 1; index < MAX_PARTS; index++) {
      this.#tails.push(new TransactionSlot({
        store,
        identifier: { option: identifier.option, identifier: `${identifier.identifier}.${index}` },
        otherIdentifiers,
        isEntry: isPartEntry,
      }));
    }
  }

  /**
   * Throws when the flow's identifier and the identifier of another store are a prefix of one another.
   *
   * @throws {InvalidConfigurationError}
   */
  assertPrefixFree(): void {
    this.#head.assertPrefixFree();
  }

  /**
   * Reads the flow. Returns `undefined` when there is none, when it has expired, and when it is not
   * complete or readable (then what is left of it is deleted).
   */
  async read(storeOptions?: TStoreOptions): Promise<StoredEmbeddedFlow | undefined> {
    const head = await this.#head.read(storeOptions);

    if (!head) {
      return;
    }

    const parts = await Promise.all(this.#tails.slice(0, head.parts - 1).map((slot) => slot.read(storeOptions)));

    const complete = parts.every((part) => part?.flowId === head.flowId);
    const serialized = complete ? [head.data, ...parts.map((part) => part!.data)].join('') : '';
    const authSession = serialized.slice(0, head.authSessionLength);
    const next = parseNext(serialized.slice(head.authSessionLength));

    // An `auth_session` that is shorter than it should be leaves no `next` list to read, so `next` covers it.
    if (!complete || !next) {
      // Delete only if the flow is still the one that was read. With a store shared between requests, another
      // request may have replaced it since, and what it wrote must not be deleted.
      if ((await this.#head.read(storeOptions))?.flowId === head.flowId) {
        await this.clear(head.parts, storeOptions);
      }
      return;
    }

    return {
      authSession,
      next,
      domain: head.domain,
      codeVerifier: head.codeVerifier,
      ...(head.audience !== undefined && { audience: head.audience }),
      expiresAt: head.expiresAt,
      parts: head.parts,
    };
  }

  /**
   * Stores the flow, replacing the one in the store. Returns the number of entries it takes.
   *
   * @param previousParts The number of entries the replaced flow took, when the caller has just read
   * it. Without it, this reads the first entry to find out, so entries of a longer replaced flow are
   * not left behind.
   *
   * @throws {EmbeddedAuthorizeError} When the `auth_session` is too large to store.
   */
  async write(flow: EmbeddedFlow, storeOptions?: TStoreOptions, previousParts?: number): Promise<number> {
    this.assertPrefixFree();

    const serialized = flow.authSession + JSON.stringify(flow.next);
    const chunks = [serialized.slice(0, HEAD_LENGTH)];

    for (let start = HEAD_LENGTH; start < serialized.length; start += PART_LENGTH) {
      chunks.push(serialized.slice(start, start + PART_LENGTH));
    }

    if (chunks.length > MAX_PARTS) {
      throw new EmbeddedAuthorizeError('The auth_session Auth0 returned is too large to store.', {
        error: 'invalid_response',
        isRetryable: false,
      });
    }

    const replaced = previousParts ?? (await this.#head.read(storeOptions))?.parts ?? 0;
    const flowId = crypto.randomUUID();

    // The first entry goes last, so a reader that finds the new first entry also finds the entries it refers
    // to. A reader that still finds the old first entry may see some new entries, and takes that as no flow.
    await Promise.all(
      chunks.slice(1).map((data, i) => this.#tails[i]!.write({ flowId, expiresAt: flow.expiresAt, data }, storeOptions))
    );
    await this.#head.write(
      {
        flowId,
        domain: flow.domain,
        codeVerifier: flow.codeVerifier,
        ...(flow.audience !== undefined && { audience: flow.audience }),
        expiresAt: flow.expiresAt,
        authSessionLength: flow.authSession.length,
        parts: chunks.length,
        data: chunks[0]!,
      },
      storeOptions
    );

    // The new flow is shorter than the one it replaced.
    for (let index = chunks.length; index < replaced; index++) {
      await this.#tails[index - 1]!.clear(storeOptions);
    }

    return chunks.length;
  }

  /**
   * Deletes the flow.
   *
   * @param parts The number of entries the flow takes, as `read()` and `write()` report it.
   */
  async clear(parts: number, storeOptions?: TStoreOptions): Promise<void> {
    // The first entry first, so a reader never finds it without the entries it refers to.
    await this.#head.clear(storeOptions);

    for (const slot of this.#tails.slice(0, parts - 1)) {
      await slot.clear(storeOptions);
    }
  }
}
