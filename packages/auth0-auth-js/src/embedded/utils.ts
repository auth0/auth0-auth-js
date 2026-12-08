import type { NextAction } from './types.js';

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

const OTP_CHANNELS: ReadonlySet<string> = new Set(['email']);

type ActionParser = (raw: JsonObject) => NextAction | undefined;

/**
 * Builds a parser for an action that carries no fields.
 */
function bare(
  action:
    | 'action:identify:email:v1'
    | 'action:identify:username:v1'
    | 'action:verify:password:v1'
): ActionParser {
  return () => ({ action });
}

const ACTION_PARSERS: ReadonlyMap<string, ActionParser> = new Map<string, ActionParser>([
  ['action:identify:email:v1', bare('action:identify:email:v1')],
  ['action:identify:username:v1', bare('action:identify:username:v1')],
  ['action:verify:password:v1', bare('action:verify:password:v1')],
  [
    'action:challenge:email:v1',
    (raw) =>
      isNonNegativeInteger(raw.index) && isString(raw.identifier)
        ? { action: 'action:challenge:email:v1', index: raw.index, identifier: raw.identifier }
        : undefined,
  ],
  [
    'action:verify:otp:v1',
    (raw) => {
      if (!isString(raw.channel) || !OTP_CHANNELS.has(raw.channel)) return undefined;
      if (raw.identifier !== undefined && !isString(raw.identifier)) return undefined;
      return {
        action: 'action:verify:otp:v1',
        channel: raw.channel as 'email',
        ...(raw.identifier !== undefined && { identifier: raw.identifier }),
      };
    },
  ],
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
