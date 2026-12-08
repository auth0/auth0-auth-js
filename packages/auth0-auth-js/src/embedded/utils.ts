import type { PasskeyCreationOptions } from '../passkey/types.js';
import type { EmbeddedDeliveryMethod, NextAction } from './types.js';

type JsonObject = Record<string, unknown>;

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isString(value: unknown): value is string {
  return typeof value === 'string';
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function isNonNegativeIntegerOrUndefined(value: unknown): value is number | undefined {
  return value === undefined || isNonNegativeInteger(value);
}

function parsePasskey(raw: JsonObject): NextAction | undefined {
  const options = raw.authn_params_public_key;
  if (!isObject(options) || !isString(options.challenge) || !isString(options.rpId)) return undefined;
  if (!isNonNegativeIntegerOrUndefined(options.timeout)) return undefined;
  if (options.userVerification !== undefined && !isString(options.userVerification)) return undefined;
  if (options.hints !== undefined && !Array.isArray(options.hints)) return undefined;
  // Each descriptor needs the `id` and `type` WebAuthn requires. One bad descriptor makes the whole item unknown:
  // dropping it would widen the credentials the browser may use.
  if (
    options.allowCredentials !== undefined &&
    (!Array.isArray(options.allowCredentials) ||
      !options.allowCredentials.every((c) => isObject(c) && isString(c.id) && isString(c.type)))
  ) {
    return undefined;
  }

  return {
    action: 'action:verify:passkey:v1',
    authnParamsPublicKey: {
      challenge: options.challenge,
      rpId: options.rpId,
      ...(options.timeout !== undefined && { timeout: options.timeout }),
      ...(options.userVerification !== undefined && { userVerification: options.userVerification }),
      ...(options.hints !== undefined && { hints: options.hints.filter(isString) }),
      ...(options.allowCredentials !== undefined && { allowCredentials: options.allowCredentials as JsonObject[] }),
    },
  };
}

const DELIVERY_METHODS: ReadonlySet<string> = new Set<EmbeddedDeliveryMethod>(['text', 'voice']);
const OTP_CHANNELS: ReadonlySet<string> = new Set(['email', 'sms', 'voice', 'totp']);

type ActionParser = (raw: JsonObject) => NextAction | undefined;

/**
 * Builds a parser for an action that carries no fields.
 */
function bare(
  action:
    | 'action:identify:email:v1'
    | 'action:identify:phone:v1'
    | 'action:identify:username:v1'
    | 'action:verify:password:v1'
    | 'action:verify:recovery-code:v1'
    | 'action:enroll:totp:v1'
    | 'action:enroll:recovery-code:v1'
): ActionParser {
  return () => ({ action });
}

/**
 * Reads the `delivery_methods` of a phone item. A method this SDK does not know cannot be chosen by the user, so
 * it is dropped. With none left, the user has nothing to pick: `undefined`, so the item is unknown.
 */
function readDeliveryMethods(value: unknown): EmbeddedDeliveryMethod[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const methods = value.filter(
    (method): method is EmbeddedDeliveryMethod => isString(method) && DELIVERY_METHODS.has(method)
  );
  return methods.length > 0 ? methods : undefined;
}

function isStringOrUndefined(value: unknown): value is string | undefined {
  return value === undefined || isString(value);
}

/**
 * An app store link is shown as a link, so only an `https:` URL is kept. Any other value is dropped, so the app
 * never gets a `javascript:` or `http:` link.
 */
function httpsLinkOrUndefined(value: string | undefined): string | undefined {
  return value !== undefined && /^https:\/\//i.test(value) ? value : undefined;
}

function parseEnrollPush(raw: JsonObject): NextAction | undefined {
  const { app_name: appName, apple_app_link: rawAppleLink, google_app_link: rawGoogleLink } = raw;
  if (!isStringOrUndefined(appName) || !isStringOrUndefined(rawAppleLink) || !isStringOrUndefined(rawGoogleLink)) {
    return undefined;
  }
  const appleAppLink = httpsLinkOrUndefined(rawAppleLink);
  const googleAppLink = httpsLinkOrUndefined(rawGoogleLink);
  return {
    action: 'action:enroll:push:v1',
    ...(appName !== undefined && { appName }),
    ...(appleAppLink !== undefined && { appleAppLink }),
    ...(googleAppLink !== undefined && { googleAppLink }),
  };
}

/**
 * Reads `{ required: boolean }`, returning `undefined` for anything else.
 */
function readRequired(value: unknown): { required: boolean } | undefined {
  return isObject(value) && typeof value.required === 'boolean' ? { required: value.required } : undefined;
}

function parseSignup(raw: JsonObject): NextAction | undefined {
  if (!isObject(raw.identifiers)) return undefined;

  const identifiers: { type: 'email' | 'phone'; required: boolean }[] = [];
  for (const [wireName, type] of [
    ['email', 'email'],
    ['phone_number', 'phone'],
  ] as const) {
    if (raw.identifiers[wireName] === undefined) continue;
    const entry = readRequired(raw.identifiers[wireName]);
    if (!entry) return undefined;
    identifiers.push({ type, ...entry });
  }

  if (raw.authentication_methods === undefined) {
    return { action: 'action:signup:v1', identifiers };
  }
  if (!isObject(raw.authentication_methods)) return undefined;

  const methods: { password?: { required: boolean }; passkey?: { required: boolean } } = {};
  for (const name of ['password', 'passkey'] as const) {
    if (raw.authentication_methods[name] === undefined) continue;
    const entry = readRequired(raw.authentication_methods[name]);
    if (!entry) return undefined;
    methods[name] = entry;
  }
  return {
    action: 'action:signup:v1',
    identifiers,
    ...(Object.keys(methods).length > 0 && { authenticationMethods: methods }),
  };
}

/**
 * Reads the WebAuthn creation options of a `signup:confirm` item. Only the fields of Auth0's closed schema are kept, so
 * a field Auth0 adds later is dropped. Returns `undefined` when a required field is missing or has the wrong type.
 */
function parseCreationOptions(options: unknown): PasskeyCreationOptions | undefined {
  if (!isObject(options) || !isString(options.challenge)) return undefined;
  const { rp, user, pubKeyCredParams: params, authenticatorSelection: selection } = options;
  if (!isObject(rp) || !isString(rp.id) || !isString(rp.name)) return undefined;
  if (!isObject(user) || !isString(user.id) || !isString(user.name) || !isString(user.displayName)) return undefined;
  if (
    !Array.isArray(params) ||
    params.length === 0 ||
    !params.every((param) => isObject(param) && isString(param.type) && Number.isInteger(param.alg))
  ) {
    return undefined;
  }
  if (
    selection !== undefined &&
    (!isObject(selection) || !isStringOrUndefined(selection.residentKey) || !isStringOrUndefined(selection.userVerification))
  ) {
    return undefined;
  }
  if (!isNonNegativeIntegerOrUndefined(options.timeout)) return undefined;

  return {
    challenge: options.challenge,
    rp: { id: rp.id, name: rp.name },
    user: { id: user.id, name: user.name, displayName: user.displayName },
    pubKeyCredParams: (params as JsonObject[]).map((param) => ({ type: param.type as string, alg: param.alg as number })),
    ...(selection !== undefined && {
      authenticatorSelection: {
        ...(selection.residentKey !== undefined && { residentKey: selection.residentKey as string }),
        ...(selection.userVerification !== undefined && { userVerification: selection.userVerification as string }),
      },
    }),
    ...(options.timeout !== undefined && { timeout: options.timeout }),
  };
}

function parseSignupConfirm(raw: JsonObject): NextAction | undefined {
  let passkey: PasskeyCreationOptions | undefined;
  if (raw.authn_params_public_key !== undefined) {
    passkey = parseCreationOptions(raw.authn_params_public_key);
    if (!passkey) return undefined;
  }
  const withPasskey = passkey && { authnParamsPublicKey: passkey };

  const options = raw.password_complexity_options;
  if (options === undefined) return { action: 'action:signup:confirm:v1', ...withPasskey };
  if (!isObject(options) || !Number.isInteger(options.min_length) || (options.min_length as number) < 1) {
    return undefined;
  }
  if (options.character_types !== undefined && !Array.isArray(options.character_types)) return undefined;
  const characterTypes = ((options.character_types as unknown[] | undefined) ?? []).filter(isString);
  return {
    action: 'action:signup:confirm:v1',
    passwordComplexity: { minLength: options.min_length as number, characterTypes },
    ...withPasskey,
  };
}

const ACTION_PARSERS: ReadonlyMap<string, ActionParser> = new Map<string, ActionParser>([
  ['action:identify:email:v1', bare('action:identify:email:v1')],
  ['action:identify:phone:v1', bare('action:identify:phone:v1')],
  ['action:identify:username:v1', bare('action:identify:username:v1')],
  ['action:verify:password:v1', bare('action:verify:password:v1')],
  ['action:verify:recovery-code:v1', bare('action:verify:recovery-code:v1')],
  [
    'action:challenge:email:v1',
    (raw) =>
      isNonNegativeInteger(raw.index) && isString(raw.identifier)
        ? { action: 'action:challenge:email:v1', index: raw.index, identifier: raw.identifier }
        : undefined,
  ],
  [
    'action:challenge:phone:v1',
    (raw) => {
      const deliveryMethods = readDeliveryMethods(raw.delivery_methods);
      if (!isNonNegativeInteger(raw.index) || !isString(raw.identifier) || !deliveryMethods) return undefined;
      return { action: 'action:challenge:phone:v1', index: raw.index, identifier: raw.identifier, deliveryMethods };
    },
  ],
  [
    'action:challenge:push:v1',
    (raw) =>
      isNonNegativeInteger(raw.index) && isString(raw.name)
        ? { action: 'action:challenge:push:v1', index: raw.index, name: raw.name }
        : undefined,
  ],
  [
    'action:verify:otp:v1',
    (raw) => {
      if (!isString(raw.channel) || !OTP_CHANNELS.has(raw.channel)) return undefined;
      if (raw.identifier !== undefined && !isString(raw.identifier)) return undefined;
      return {
        action: 'action:verify:otp:v1',
        channel: raw.channel as 'email' | 'sms' | 'voice' | 'totp',
        ...(raw.identifier !== undefined && { identifier: raw.identifier }),
      };
    },
  ],
  [
    'action:verify:oob:v1',
    (raw) =>
      isNonNegativeInteger(raw.poll_in_ms) && isStringOrUndefined(raw.uri)
        ? {
            action: 'action:verify:oob:v1',
            pollInMs: raw.poll_in_ms,
            ...(raw.uri !== undefined && raw.uri !== '' && { uri: raw.uri }),
          }
        : undefined,
  ],
  [
    'action:confirm:recovery-code:v1',
    (raw) =>
      isString(raw.new_code) ? { action: 'action:confirm:recovery-code:v1', newCode: raw.new_code } : undefined,
  ],
  ['action:enroll:totp:v1', bare('action:enroll:totp:v1')],
  [
    'action:confirm:totp:v1',
    (raw) => (isString(raw.uri) && raw.uri !== '' ? { action: 'action:confirm:totp:v1', uri: raw.uri } : undefined),
  ],
  [
    'action:enroll:phone:v1',
    (raw) => {
      const deliveryMethods = readDeliveryMethods(raw.delivery_methods);
      return deliveryMethods ? { action: 'action:enroll:phone:v1', deliveryMethods } : undefined;
    },
  ],
  ['action:enroll:push:v1', parseEnrollPush],
  ['action:enroll:recovery-code:v1', bare('action:enroll:recovery-code:v1')],
  ['action:verify:passkey:v1', parsePasskey],
  ['action:signup:v1', parseSignup],
  ['action:signup:confirm:v1', parseSignupConfirm],
]);

/**
 * Turns one item of the server's `next` list into a {@link NextAction}.
 *
 * An action this SDK does not model, or a modeled action with a field of the wrong type, becomes
 * `{ action: 'unknown', rawAction }`. It never throws, so one odd item cannot hide the others.
 *
 * @internal
 */
export function parseNextAction(raw: unknown): NextAction {
  if (!isObject(raw) || !isString(raw.action)) {
    return { action: 'unknown', rawAction: '' };
  }
  return ACTION_PARSERS.get(raw.action)?.(raw) ?? { action: 'unknown', rawAction: raw.action };
}

/**
 * Reads the body of a `403 insufficient_authorization` response.
 *
 * Returns `undefined` when the body is not a usable step (no `auth_session`, or no `next` items),
 * so the caller can report an invalid response instead of handing the app a step it cannot use.
 *
 * @internal
 */
export function parseInsufficientAuthorization(
  body: unknown
): { authSession: string; next: NextAction[]; reason?: string } | undefined {
  if (!isObject(body)) return undefined;
  if (!isString(body.auth_session) || body.auth_session === '') return undefined;
  if (!Array.isArray(body.next) || body.next.length === 0) return undefined;

  return {
    authSession: body.auth_session,
    next: body.next.map(parseNextAction),
    ...(isString(body.error_description) && body.error_description !== '' && { reason: body.error_description }),
  };
}

/**
 * Parses a response body as JSON. Returns `undefined` when it is not valid JSON.
 *
 * @internal
 */
export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * Reads the fields the SDK uses from a parsed error body. Returns `undefined` when the body is
 * not an object with a string `error`.
 *
 * @internal
 */
export function parseErrorBody(
  body: unknown
): { error: string; errorDescription?: string; customErrorCode?: string; customErrorMessage?: string } | undefined {
  if (!isObject(body) || !isString(body.error)) return undefined;

  return {
    error: body.error,
    ...(isString(body.error_description) && { errorDescription: body.error_description }),
    ...(isString(body.custom_error_code) && { customErrorCode: body.custom_error_code }),
    ...(isString(body.custom_error_message) && { customErrorMessage: body.custom_error_message }),
  };
}

/**
 * Reads `authorization_code` from the body of a successful response. Returns `undefined` when it
 * is missing or empty.
 *
 * @internal
 */
export function parseAuthorizationCode(body: unknown): string | undefined {
  return isObject(body) && isString(body.authorization_code) && body.authorization_code !== ''
    ? body.authorization_code
    : undefined;
}
