import type { EmbeddedDeliveryMethod, EmbeddedReason, NextAction } from '@auth0/auth0-server-js';
import { renderSVG } from 'uqr';

/**
 * An enrollment `uri` holds a secret (the TOTP key, or the link that binds the push app). The QR code is drawn
 * here, on this server, so the secret never goes to a QR image service. It goes to the page as a `data:` URL for
 * an `<img>`: the page escapes it like any other value, and nothing in an image runs. Undefined when the `uri` is
 * too long for a QR code: the page then shows the screen without it.
 */
const qrCode = (uri: string): string | undefined => {
  try {
    const svg = renderSVG(uri, { ecc: 'M', border: 2, pixelSize: 6 });
    return `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}`;
  } catch {
    return undefined;
  }
};

/** The key of an `otpauth://` URI, for a user who types it into the app instead of scanning the QR code. */
const totpSecret = (uri: string): string => {
  try {
    return new URL(uri).searchParams.get('secret') ?? '';
  } catch {
    return '';
  }
};

/**
 * What the login page shows for one thing the user can do. Auth0 decides which of them are offered, and
 * more than one can be offered at once, so the page shows all of them.
 */
export type Card =
  | { kind: 'identify'; type: 'email' | 'phone' | 'username' }
  | { kind: 'challenge-email'; index: number; identifier: string }
  | { kind: 'challenge-phone'; index: number; identifier: string; deliveryMethods: ('text' | 'voice')[] }
  | { kind: 'challenge-push'; index: number; name: string }
  | { kind: 'otp'; otpType: 'oob' | 'totp'; identifier?: string }
  | { kind: 'password' }
  | { kind: 'passkey' }
  | { kind: 'oob'; pollInMs: number; enrollment: boolean; qrCode?: string }
  | { kind: 'recovery-code' }
  | { kind: 'confirm-recovery-code'; newCode: string }
  | { kind: 'enroll-totp' }
  | { kind: 'confirm-totp'; qrCode?: string; secret: string }
  | { kind: 'enroll-phone'; deliveryMethods: EmbeddedDeliveryMethod[] }
  | { kind: 'enroll-push'; appName?: string; appleAppLink?: string; googleAppLink?: string }
  | { kind: 'enroll-recovery-code' }
  | { kind: 'signup' }
  | { kind: 'signup-confirm'; passwordComplexity?: { minLength: number; characterTypes: string[] } };

export interface Screen {
  cards: Card[];
  /** Auth0 offered something this example has no screen for. Offer a redirect login instead. */
  hasUnsupported: boolean;
  /**
   * Whether the page may offer "Start over". Not after Auth0 has replaced the user's recovery code: the new code
   * is stored only in the login in progress, and starting over would lose it.
   */
  canStartOver: boolean;
}

/**
 * Turns the `next` list into screens. The screen comes from `action`, never from the position in the list.
 */
export function toScreen(next: NextAction[]): Screen {
  const cards: Card[] = [];
  let hasUnsupported = false;

  for (const item of next) {
    switch (item.action) {
      case 'action:identify:email:v1':
        cards.push({ kind: 'identify', type: 'email' });
        break;
      case 'action:identify:phone:v1':
        cards.push({ kind: 'identify', type: 'phone' });
        break;
      case 'action:identify:username:v1':
        cards.push({ kind: 'identify', type: 'username' });
        break;
      case 'action:challenge:email:v1':
        cards.push({ kind: 'challenge-email', index: item.index, identifier: item.identifier });
        break;
      case 'action:challenge:phone:v1':
        cards.push({
          kind: 'challenge-phone',
          index: item.index,
          identifier: item.identifier,
          deliveryMethods: item.deliveryMethods,
        });
        break;
      case 'action:challenge:push:v1':
        cards.push({ kind: 'challenge-push', index: item.index, name: item.name });
        break;
      case 'action:verify:otp:v1':
        // `channel` says where the code went. An authenticator app code is `totp`, anything else is `oob`.
        cards.push({ kind: 'otp', otpType: item.channel === 'totp' ? 'totp' : 'oob', identifier: item.identifier });
        break;
      case 'action:verify:password:v1':
        cards.push({ kind: 'password' });
        break;
      case 'action:verify:passkey:v1':
        // The options go to the browser from their own route: this page only needs to know a passkey is offered.
        cards.push({ kind: 'passkey' });
        break;
      case 'action:verify:oob:v1':
        // A push enrollment also has the `uri` to scan. A push approval has none.
        cards.push({
          kind: 'oob',
          pollInMs: item.pollInMs,
          enrollment: item.uri !== undefined,
          ...(item.uri && { qrCode: qrCode(item.uri) }),
        });
        break;
      case 'action:verify:recovery-code:v1':
        cards.push({ kind: 'recovery-code' });
        break;
      case 'action:confirm:recovery-code:v1':
        cards.push({ kind: 'confirm-recovery-code', newCode: item.newCode });
        break;
      case 'action:enroll:totp:v1':
        cards.push({ kind: 'enroll-totp' });
        break;
      case 'action:confirm:totp:v1':
        cards.push({ kind: 'confirm-totp', ...(item.uri && { qrCode: qrCode(item.uri) }), secret: totpSecret(item.uri) });
        break;
      case 'action:enroll:phone:v1':
        cards.push({ kind: 'enroll-phone', deliveryMethods: item.deliveryMethods });
        break;
      case 'action:enroll:push:v1':
        // The SDK keeps the app links only when they are `https://` links, so they are safe to use as links.
        cards.push({
          kind: 'enroll-push',
          appName: item.appName,
          appleAppLink: item.appleAppLink,
          googleAppLink: item.googleAppLink,
        });
        break;
      case 'action:enroll:recovery-code:v1':
        cards.push({ kind: 'enroll-recovery-code' });
        break;
      case 'action:signup:v1':
        cards.push({ kind: 'signup' });
        break;
      case 'action:signup:confirm:v1':
        cards.push({ kind: 'signup-confirm', passwordComplexity: item.passwordComplexity });
        break;
      default:
        // An action this example does not show, or one the SDK does not know (`unknown`).
        hasUnsupported = true;
    }
  }

  return { cards, hasUnsupported, canStartOver: !cards.some((card) => card.kind === 'confirm-recovery-code') };
}

/**
 * The message for a `reason`. A wrong identifier and a wrong code look the same on purpose: do not try to
 * tell them apart. Auth0 adds reasons over time, so every other one is a generic "try again".
 */
export function messageFor(reason: EmbeddedReason | undefined): string | undefined {
  switch (reason) {
    case undefined:
    case 'authorization_pending':
      // Not an error: the waiting screen shows again.
      return undefined;
    case 'invalid_identifier_or_code':
    case 'invalid_code':
      return 'That code did not work. Check it and try again.';
    case 'invalid_identifier_or_password':
      return 'The username or password is not right.';
    case 'invalid_passkey':
      return 'That passkey did not work. Try again.';
    case 'invalid_password':
      return 'That password does not meet the rules below.';
    case 'invalid_phone':
      return 'That phone number did not work. Use the international format, for example +14155550100.';
    case 'too_many_requests':
      return 'Too many codes were sent to this phone. Wait a while, or choose another way.';
    case 'enrollment_expired':
      return 'The QR code expired. Choose how to set up your second factor again.';
    case 'password_required':
      return 'Choose a password.';
    case 'password_not_accepted':
      return 'This account does not use a password. Continue without one.';
    default:
      return 'That did not work. Please try again.';
  }
}
