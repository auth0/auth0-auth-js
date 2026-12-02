/**
 * A tiny stand-in for Auth0 that lets this example run without a tenant: `AUTH0_DOMAIN` empty means
 * "use this". It answers the endpoints the example needs, through the SDK's `customFetch`: discovery, the
 * signing keys, `POST /e/authorize` and `POST /oauth/token`.
 *
 * It is NOT Auth0 and it is not a reference for what the real server does. It only follows the same
 * shapes, closely enough to show the screens: a request body may carry only the fields of its action, an action
 * must be in the last `next` list, an `auth_session` is about 4 KB and can be used once, and a wrong one-time
 * code gives a `reason`. It has no passkeys: a passkey needs a custom domain, so use a real tenant to try that
 * screen.
 *
 * Demo users (password `Passw0rd!`, one-time code `123456`):
 * - `jane@example.com`, username `jane`, phone `+14155550100`: signs in with a code or a password.
 * - `max@example.com`, username `max`, phone `+14155550101`: the same, then a second factor: a push
 *   notification (approved by the demo after a few seconds) or the recovery code `RECOV-1234`. Using the
 *   recovery code replaces it at once, as Auth0 does: the next one is `RECOV-5678`, and so on.
 * - `sam@example.com`, username `sam`, phone `+14155550102`: the same, then Auth0 asks to set up a second
 *   factor: an authenticator app (scan the QR code with a real app, or type `123456`), a phone (any number in
 *   international format, code `123456`) or push notifications (approved by the demo after a few seconds), then
 *   a recovery code. The demo forgets the setup when the login ends, so every login asks again. A setup that is
 *   not finished within 2 minutes is dropped, the way Auth0 drops one whose transaction expired.
 * - Anyone can sign up with an email address, a code (`123456`) and a password of 8 characters or more
 *   with a lowercase letter and a digit.
 */
import { createHash, createHmac, randomBytes, randomInt, randomUUID } from 'node:crypto';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import type { JWK } from 'jose';

export const DEMO_DOMAIN = 'demo.auth0.test';
export const DEMO_USER = { email: 'jane@example.com', username: 'jane', phone: '+14155550100', password: 'Passw0rd!', otp: '123456' };
export const DEMO_MFA_USER = { email: 'max@example.com', username: 'max', phone: '+14155550101', recoveryCode: 'RECOV-1234' };
export const DEMO_ENROLL_USER = { email: 'sam@example.com', username: 'sam', phone: '+14155550102' };

/** The database connection the demo knows. With a tenant the name comes from `AUTH0_CONNECTION`. */
export const DEMO_CONNECTION = 'Username-Password-Authentication';
const SESSION_LIFETIME_MS = 15 * 60 * 1000;
const MAX_WRONG_CODES = 5;
const AUTH_SESSION_LENGTH = 3800;
const POLL_IN_MS = 2000;
/** How long after the push the demo "user" approves it. */
const PUSH_APPROVED_AFTER_MS = 5000;
/** How long a started setup waits for its finish step. Short, so you can see what the example does then. */
const ENROLLMENT_EXPIRES_AFTER_MS = 2 * 60 * 1000;

interface DemoUser {
  sub: string;
  email: string;
  username?: string;
  phone?: string;
  name: string;
  mfa: boolean;
  /** Has no second factor yet, and the tenant requires one: Auth0 asks to set one up. */
  mustEnroll?: boolean;
}

const USERS: DemoUser[] = [
  { sub: 'auth0|demo-jane', email: DEMO_USER.email, username: DEMO_USER.username, phone: DEMO_USER.phone, name: 'Jane Doe', mfa: false },
  { sub: 'auth0|demo-max', email: DEMO_MFA_USER.email, username: DEMO_MFA_USER.username, phone: DEMO_MFA_USER.phone, name: 'Max Mustermann', mfa: true },
  {
    sub: 'auth0|demo-sam',
    email: DEMO_ENROLL_USER.email,
    username: DEMO_ENROLL_USER.username,
    phone: DEMO_ENROLL_USER.phone,
    name: 'Sam Smith',
    mfa: false,
    mustEnroll: true,
  },
];

/** The enrollment that waits for its finish step, when it started, and the item that finishes it. */
type Pending = { startedAt: number; item: NextItem } & ({ factor: 'totp'; key: Buffer } | { factor: 'phone' } | { factor: 'push' });

interface FlowState {
  capabilities: Set<string>;
  /** The actions of the last `next` list: anything else is `invalid_request`, like on the real server. */
  offered: Set<string>;
  scope: string;
  audience?: string;
  codeChallenge: string;
  expiresAt: number;
  /** The user this flow is about, once identified. Stays undefined for an unknown identifier. */
  user?: DemoUser;
  /** `signup` after the user chose "Sign up". */
  mode: 'login' | 'signup';
  signupEmail?: string;
  channel: 'email' | 'sms' | 'voice';
  primaryDone: boolean;
  wrongCodes: number;
  pushStartedAt?: number;
  /** The enroll offers, once Auth0 asked to set up a second factor. */
  enrollOffers?: NextItem[];
  pending?: Pending;
  /** Whether the recovery code step comes after the first enrollment. */
  recoveryDue?: boolean;
  /** When the last answer was sealed: a push poll sooner than `POLL_IN_MS` after it gets `slow_down`. */
  sealedAt: number;
  used: boolean;
}

/** What each action may carry besides `client_id`, `auth_session` and `action` (the real schemas are closed). */
const ACTION_FIELDS: Record<string, string[]> = {
  'action:identify:email:v1': ['email'],
  'action:identify:phone:v1': ['phone'],
  'action:identify:username:v1': ['username'],
  'action:challenge:email:v1': ['index'],
  'action:challenge:phone:v1': ['index', 'delivery_method'],
  'action:challenge:push:v1': ['index'],
  'action:verify:otp:v1': ['otp', 'type'],
  'action:verify:password:v1': ['password'],
  'action:verify:oob:v1': [],
  'action:verify:recovery-code:v1': ['code'],
  'action:confirm:recovery-code:v1': [],
  'action:enroll:totp:v1': [],
  'action:confirm:totp:v1': ['otp'],
  'action:enroll:phone:v1': ['phone', 'delivery_method'],
  'action:enroll:push:v1': [],
  'action:enroll:recovery-code:v1': [],
  'action:signup:v1': [],
  'action:signup:confirm:v1': ['password'],
};

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** The base32 text of a TOTP key, as an authenticator app reads it. */
const base32 = (bytes: Buffer): string => {
  let out = '';
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return bits > 0 ? out + BASE32[(value << (5 - bits)) & 31] : out;
};

/** The 6-digit TOTP code of `key` for one 30-second step (RFC 6238, SHA-1, as authenticator apps use). */
const totpCode = (key: Buffer, step: number): string => {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = createHmac('sha1', key).update(counter).digest();
  const offset = hmac[hmac.length - 1]! & 0xf;
  return String((hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
};

/** A code from the app, for the current step or the one before or after it (clocks drift). */
const totpMatches = (key: Buffer, code: unknown): boolean => {
  const step = Math.floor(Date.now() / 30_000);
  return [-1, 0, 1].some((drift) => totpCode(key, step + drift) === code);
};

/** One item of the `next` list, in the wire shape: `action` and the fields that go with it. */
type NextItem = { action: string; [field: string]: unknown };

const json = (body: unknown, status: number) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

const failure = (error: string, description: string | undefined, status: number) =>
  json({ error, ...(description && { error_description: description }) }, status);

export interface DemoAuth0Options {
  clientId: string;
  clientSecret: string;
  /** Called with what the user would receive by email or text, so the example can show it. */
  onOneTimeCode?: (address: string, code: string) => void;
}

/**
 * Builds the stand-in. The returned function has the signature of `fetch`, so it can be passed as
 * `customFetch`.
 */
export async function createDemoAuth0(options: DemoAuth0Options): Promise<typeof fetch> {
  const { clientId, clientSecret } = options;
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid: 'demo-key', alg: 'RS256', use: 'sig' };
  const flows = new Map<string, FlowState>();
  const codes = new Map<string, { codeChallenge: string; scope: string; audience?: string; user: DemoUser }>();
  let signups = 0;
  // The recovery code of the demo user with a second factor. Auth0 replaces it when it is used, not when the
  // user confirms the new one, so a login that is lost in between leaves the user with the new code only.
  let recoveryCode = DEMO_MFA_USER.recoveryCode;
  let recoveryCodes = 0;

  const mask = (email: string) => `${email[0]}***@${email.split('@')[1]}`;
  const maskPhone = (phone: string) => `${phone.slice(0, 2)}******${phone.slice(-4)}`;

  const sealNext = (flow: FlowState, next: NextItem[], reason?: string) => {
    // Auth0's `auth_session` is an opaque string of about 4 KB. This one is a random id and padding.
    const id = randomUUID();
    for (const [key, stored] of flows) {
      if (stored.expiresAt < Date.now()) {
        flows.delete(key);
      }
    }
    flow.offered = new Set(next.map((item) => item.action));
    flow.sealedAt = Date.now();
    flows.set(id, flow);
    const authSession = (id + randomBytes(AUTH_SESSION_LENGTH).toString('base64url')).slice(0, AUTH_SESSION_LENGTH);
    return json(
      { error: 'insufficient_authorization', auth_session: authSession, next, ...(reason && { error_description: reason }) },
      403
    );
  };

  const has = (flow: FlowState, action: string) => flow.capabilities.has(action);

  /** What the first step offers: sign in with what the capabilities allow, and signup when it is possible. */
  const firstNext = (flow: FlowState) => {
    const next: NextItem[] = [];
    const code = (kind: 'email' | 'phone') =>
      has(flow, `action:identify:${kind}:v1`) && has(flow, `action:challenge:${kind}:v1`) && has(flow, 'action:verify:otp:v1');
    if (code('email') || (has(flow, 'action:identify:email:v1') && has(flow, 'action:verify:password:v1'))) {
      next.push({ action: 'action:identify:email:v1' });
    }
    if (code('phone')) {
      next.push({ action: 'action:identify:phone:v1' });
    }
    if (has(flow, 'action:identify:username:v1') && has(flow, 'action:verify:password:v1')) {
      next.push({ action: 'action:identify:username:v1' });
    }
    // Signup is offered when `signup:confirm` is declared and an identifier can be verified with a code.
    if (has(flow, 'action:signup:v1') && has(flow, 'action:signup:confirm:v1') && code('email')) {
      next.push({
        action: 'action:signup:v1',
        identifiers: { email: { required: true } },
        authentication_methods: { password: { required: true } },
      });
    }
    return next;
  };

  const authorize = async (request: Request) => {
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return failure('invalid_request', 'Body must be JSON', 400);
    }

    return typeof body.auth_session !== 'string' ? initiate(body) : continueFlow(body);
  };

  const initiate = (body: Record<string, unknown>) => {
    const allowed = ['client_id', 'client_secret', 'connection', 'capabilities', 'scope', 'audience', 'code_challenge', 'code_challenge_method'];
    if (Object.keys(body).some((key) => !allowed.includes(key))) {
      return failure('invalid_request', 'Unknown field in the request', 400);
    }
    if (body.client_id !== clientId || body.client_secret !== clientSecret) {
      return failure('invalid_client', 'Client authentication failed', 401);
    }
    if (body.connection !== DEMO_CONNECTION) {
      return failure('invalid_request', 'Unknown connection', 400);
    }
    if (!Array.isArray(body.capabilities) || body.capabilities.length === 0 || typeof body.code_challenge !== 'string') {
      return failure('invalid_request', 'capabilities and a code_challenge are required', 400);
    }
    if (body.code_challenge_method !== 'S256') {
      return failure('invalid_request', 'Only S256 is supported', 400);
    }

    const flow: FlowState = {
      capabilities: new Set(body.capabilities as string[]),
      offered: new Set(),
      scope: typeof body.scope === 'string' ? body.scope : 'openid',
      audience: typeof body.audience === 'string' ? body.audience : undefined,
      codeChallenge: body.code_challenge,
      expiresAt: Date.now() + SESSION_LIFETIME_MS,
      mode: 'login',
      channel: 'email',
      primaryDone: false,
      wrongCodes: 0,
      sealedAt: 0,
      used: false,
    };
    const next = firstNext(flow);

    return next.length === 0 ? failure('access_denied', 'no_next_steps', 403) : sealNext(flow, next);
  };

  const findUser = (field: 'email' | 'phone' | 'username', value: string) => USERS.find((user) => user[field] === value);

  const otpItem = (flow: FlowState) => {
    const identifier = flow.signupEmail
      ? mask(flow.signupEmail)
      : flow.user
        ? flow.channel === 'email'
          ? mask(flow.user.email)
          : maskPhone(flow.user.phone ?? '')
        : undefined;

    return { action: 'action:verify:otp:v1', channel: flow.channel, ...(identifier && { identifier }) };
  };

  /**
   * Auth0 asks a user with no second factor to set one up: one item per factor the tenant has, that the client
   * declared with its finish action, and that did not prove the first factor (a phone code rules out phone).
   */
  const enrollmentOffer = (flow: FlowState, byPhone: boolean) => {
    const offers: NextItem[] = [];
    if (has(flow, 'action:enroll:push:v1') && has(flow, 'action:verify:oob:v1')) {
      offers.push({
        action: 'action:enroll:push:v1',
        app_name: 'Auth0 Guardian',
        apple_app_link: 'https://apps.apple.com/app/id1093447833',
        google_app_link: 'https://play.google.com/store/apps/details?id=com.auth0.guardian',
      });
    }
    if (has(flow, 'action:enroll:totp:v1') && has(flow, 'action:confirm:totp:v1')) {
      offers.push({ action: 'action:enroll:totp:v1' });
    }
    if (!byPhone && has(flow, 'action:enroll:phone:v1') && has(flow, 'action:verify:otp:v1')) {
      offers.push({ action: 'action:enroll:phone:v1', delivery_methods: ['text', 'voice'] });
    }
    if (offers.length === 0) {
      return failure('access_denied', 'no_eligible_factors', 403);
    }
    flow.enrollOffers = offers;
    flow.recoveryDue = has(flow, 'action:enroll:recovery-code:v1') && has(flow, 'action:confirm:recovery-code:v1');
    return sealNext(flow, offers);
  };

  /** While an enrollment waits: its finish item first, then the enroll offers again, so the user can start over. */
  const pendingNext = (flow: FlowState) => [flow.pending!.item, ...(flow.enrollOffers ?? [])];

  const enrollmentExpired = (flow: FlowState) =>
    flow.pending !== undefined && Date.now() - flow.pending.startedAt > ENROLLMENT_EXPIRES_AFTER_MS;

  /**
   * The setup took too long. Like Auth0, the answer has only the enroll offers: with `enrollment_expired` for a
   * push setup, and with no reason for the others (Auth0's enrollment transaction went stale).
   */
  const enrollmentDropped = (flow: FlowState) => {
    const reason = flow.pending?.factor === 'push' ? 'enrollment_expired' : undefined;
    flow.pending = undefined;
    return sealNext(flow, flow.enrollOffers ?? [], reason);
  };

  /** The first factor is set up. The recovery code step comes next when it is due, alone and not skippable. */
  const enrolled = (flow: FlowState) => {
    flow.pending = undefined;
    flow.wrongCodes = 0;
    if (flow.recoveryDue) {
      flow.recoveryDue = false;
      return sealNext(flow, [{ action: 'action:enroll:recovery-code:v1' }]);
    }
    return issueCode(flow);
  };

  /** The steps after the first factor: a second factor for users who have one, or the end of the login. */
  const afterPrimary = (flow: FlowState, byPhone = false) => {
    flow.primaryDone = true;
    if (flow.user?.mustEnroll) {
      return enrollmentOffer(flow, byPhone);
    }
    if (!flow.user?.mfa) {
      return issueCode(flow);
    }
    const next: NextItem[] = [];
    if (has(flow, 'action:challenge:push:v1') && has(flow, 'action:verify:oob:v1')) {
      next.push({ action: 'action:challenge:push:v1', index: 0, name: 'Demo phone' });
    }
    if (has(flow, 'action:verify:recovery-code:v1') && has(flow, 'action:confirm:recovery-code:v1')) {
      next.push({ action: 'action:verify:recovery-code:v1' });
    }
    return next.length === 0 ? failure('access_denied', 'no_eligible_factors', 403) : sealNext(flow, next);
  };

  const continueFlow = (body: Record<string, unknown>) => {
    const authSession = String(body.auth_session);
    const flow = flows.get(authSession.slice(0, 36));
    if (!flow || flow.expiresAt < Date.now() || flow.used) {
      return failure('invalid_grant', 'Invalid or expired session', 400);
    }

    const action = String(body.action);
    const fields = ACTION_FIELDS[action];
    if (!fields || !flow.capabilities.has(action) || !flow.offered.has(action)) {
      return failure('invalid_request', 'Action is not available', 400);
    }
    // The demo user has one email address, one phone number and one push device.
    if ('index' in body && body.index !== 0) {
      return failure('invalid_request', 'Unknown index', 400);
    }
    const extra = Object.keys(body).filter((key) => !['client_id', 'auth_session', 'action', ...fields].includes(key));
    if (body.client_id !== clientId || extra.length > 0) {
      return failure('invalid_request', 'Unknown field in the request', 400);
    }

    flow.used = true;
    // The next answer is for a copy: a used `auth_session` keeps pointing at the old state.
    const next: FlowState = { ...flow, used: false };

    switch (action) {
      case 'action:identify:email:v1':
      case 'action:identify:phone:v1':
      case 'action:identify:username:v1':
        return identify(next, action, body);
      case 'action:challenge:email:v1':
      case 'action:challenge:phone:v1':
        return challenge(next, action, body);
      case 'action:verify:otp:v1':
        return verifyOtp(next, body);
      case 'action:verify:password:v1':
        return next.user && body.password === DEMO_USER.password
          ? afterPrimary(next)
          : sealNext(next, [{ action: 'action:verify:password:v1' }], 'invalid_identifier_or_password');
      case 'action:challenge:push:v1':
        next.pushStartedAt = Date.now();
        return sealNext(next, [{ action: 'action:verify:oob:v1', poll_in_ms: POLL_IN_MS }]);
      case 'action:verify:oob:v1':
        return verifyOob(next);
      case 'action:verify:recovery-code:v1':
        if (body.code !== recoveryCode) {
          return sealNext(next, [{ action: 'action:verify:recovery-code:v1' }], 'invalid_code');
        }
        recoveryCodes += 1;
        recoveryCode = `RECOV-${5677 + recoveryCodes}`;
        return sealNext(next, [{ action: 'action:confirm:recovery-code:v1', new_code: recoveryCode }]);
      case 'action:confirm:recovery-code:v1':
        return issueCode(next);
      case 'action:enroll:totp:v1':
        return enrollTotp(next);
      case 'action:confirm:totp:v1':
        return confirmTotp(next, body);
      case 'action:enroll:phone:v1':
        return enrollPhone(next, body);
      case 'action:enroll:push:v1':
        next.pending = {
          factor: 'push',
          startedAt: Date.now(),
          // Auth0 sends the link that the Guardian app scans. This one only looks like a link.
          item: { action: 'action:verify:oob:v1', poll_in_ms: POLL_IN_MS, uri: `demo-push://enroll?tx=${randomBytes(12).toString('base64url')}` },
        };
        return sealNext(next, pendingNext(next));
      case 'action:enroll:recovery-code:v1':
        // Like Auth0, the code is in this answer only.
        return sealNext(next, [{ action: 'action:confirm:recovery-code:v1', new_code: `RECOV-${randomInt(1000, 10000)}` }]);
      case 'action:signup:v1':
        next.mode = 'signup';
        return sealNext(next, [{ action: 'action:identify:email:v1' }]);
      default:
        // action:signup:confirm:v1
        return confirmSignup(next, body);
    }
  };

  const identify = (flow: FlowState, action: string, body: Record<string, unknown>) => {
    const field = action.split(':')[2] as 'email' | 'phone' | 'username';
    const value = String(body[field]);

    // Signup: whatever the address, a code goes to it. The demo does not say whether the account exists.
    if (flow.mode === 'signup') {
      flow.signupEmail = value;
        options.onOneTimeCode?.(value, DEMO_USER.otp);
      return sealNext(flow, [otpItem(flow), { action: 'action:challenge:email:v1', index: 0, identifier: mask(value) }]);
    }

    // Like Auth0, answer the same way for a user who does not exist.
    flow.user = findUser(field, value);
    const items: NextItem[] = [];
    if (field === 'email' && has(flow, 'action:challenge:email:v1') && has(flow, 'action:verify:otp:v1')) {
      items.push({ action: 'action:challenge:email:v1', index: 0, identifier: mask(flow.user?.email ?? value) });
    }
    if (field === 'phone' && has(flow, 'action:challenge:phone:v1') && has(flow, 'action:verify:otp:v1')) {
      items.push({
        action: 'action:challenge:phone:v1',
        index: 0,
        identifier: maskPhone(flow.user?.phone ?? value),
        delivery_methods: ['text', 'voice'],
      });
    }
    if (field !== 'phone' && has(flow, 'action:verify:password:v1')) {
      items.push({ action: 'action:verify:password:v1' });
    }
    return sealNext(flow, items);
  };

  const challenge = (flow: FlowState, action: string, body: Record<string, unknown>) => {
    flow.channel = action === 'action:challenge:phone:v1' ? (body.delivery_method === 'voice' ? 'voice' : 'sms') : 'email';
    if (flow.user) {
      options.onOneTimeCode?.(flow.channel === 'email' ? flow.user.email : (flow.user.phone ?? ''), DEMO_USER.otp);
    } else if (flow.signupEmail) {
      options.onOneTimeCode?.(flow.signupEmail, DEMO_USER.otp);
    }
    return sealNext(flow, [otpItem(flow)]);
  };

  const verifyOtp = (flow: FlowState, body: Record<string, unknown>) => {
    if (flow.pending?.factor === 'phone') {
      // A phone enrollment is finished with an `oob` code. `totp` is for an app the user already has.
      if (body.type !== 'oob') {
        return failure('invalid_request', 'The requested factor is not available.', 400);
      }
      if (enrollmentExpired(flow)) {
        return enrollmentDropped(flow);
      }
      return body.otp === DEMO_USER.otp ? enrolled(flow) : wrongEnrollmentCode(flow);
    }
    if ((flow.user || flow.mode === 'signup') && body.otp === DEMO_USER.otp) {
      if (flow.mode === 'signup') {
        return sealNext(flow, [
          { action: 'action:signup:confirm:v1', password_complexity_options: { min_length: 8, character_types: ['lowercase', 'number'] } },
        ]);
      }
      return afterPrimary(flow, flow.channel !== 'email');
    }
    flow.wrongCodes += 1;
    if (flow.wrongCodes >= MAX_WRONG_CODES) {
      return failure('access_denied', 'too_many_wrong_otp_attempts', 403);
    }
    return sealNext(flow, [otpItem(flow)], 'invalid_identifier_or_code');
  };

  const verifyOob = (flow: FlowState) => {
    const pending = flow.pending;
    if (pending?.factor === 'push' && enrollmentExpired(flow)) {
      return enrollmentDropped(flow);
    }
    const item = pending?.factor === 'push' ? pendingNext(flow) : [{ action: 'action:verify:oob:v1', poll_in_ms: POLL_IN_MS }];
    // Polled before `poll_in_ms` had passed since the last answer: `slow_down`, and the wait starts again.
    if (Date.now() - flow.sealedAt < POLL_IN_MS) {
      return sealNext(flow, item, 'slow_down');
    }
    const startedAt = pending?.factor === 'push' ? pending.startedAt : (flow.pushStartedAt ?? 0);
    if (Date.now() - startedAt < PUSH_APPROVED_AFTER_MS) {
      return sealNext(flow, item, 'authorization_pending');
    }
    return pending?.factor === 'push' ? enrolled(flow) : issueCode(flow);
  };

  const enrollTotp = (flow: FlowState) => {
    const key = randomBytes(20);
    const account = encodeURIComponent(flow.user?.email ?? 'user');
    const uri = `otpauth://totp/Demo:${account}?secret=${base32(key)}&issuer=Demo&algorithm=SHA1&digits=6&period=30`;
    flow.pending = { factor: 'totp', key, startedAt: Date.now(), item: { action: 'action:confirm:totp:v1', uri } };
    return sealNext(flow, pendingNext(flow));
  };

  const wrongEnrollmentCode = (flow: FlowState) => {
    flow.wrongCodes += 1;
    if (flow.wrongCodes >= MAX_WRONG_CODES) {
      return failure('access_denied', 'too_many_wrong_otp_attempts', 403);
    }
    return sealNext(flow, pendingNext(flow), 'invalid_code');
  };

  const confirmTotp = (flow: FlowState, body: Record<string, unknown>) => {
    const pending = flow.pending;
    if (pending?.factor !== 'totp') {
      return failure('invalid_request', 'The action is not valid in the current state: no TOTP enrollment is in progress.', 400);
    }
    if (enrollmentExpired(flow)) {
      return enrollmentDropped(flow);
    }
    // The demo also takes `123456`, so you can try it without an app.
    return body.otp === DEMO_USER.otp || totpMatches(pending.key, body.otp) ? enrolled(flow) : wrongEnrollmentCode(flow);
  };

  const enrollPhone = (flow: FlowState, body: Record<string, unknown>) => {
    if (body.delivery_method !== 'text' && body.delivery_method !== 'voice') {
      return failure('invalid_request', 'delivery_method must be text or voice', 400);
    }
    const offer = flow.enrollOffers?.find((item) => item.action === 'action:enroll:phone:v1');
    if (!(offer?.delivery_methods as string[] | undefined)?.includes(body.delivery_method)) {
      // Refused after the auth_session was used, like a real handler error with replay protection on.
      return failure('invalid_request', 'The requested delivery method is not available.', 400);
    }
    const phone = String(body.phone ?? '');
    if (!/^\+[1-9][0-9]{7,14}$/.test(phone)) {
      flow.pending = undefined;
      return sealNext(flow, flow.enrollOffers ?? [], 'invalid_phone');
    }
    const channel = body.delivery_method === 'voice' ? 'voice' : 'sms';
    options.onOneTimeCode?.(phone, DEMO_USER.otp);
    flow.pending = {
      factor: 'phone',
      startedAt: Date.now(),
      item: { action: 'action:verify:otp:v1', channel, identifier: maskPhone(phone) },
    };
    return sealNext(flow, pendingNext(flow));
  };

  const confirmSignup = (flow: FlowState, body: Record<string, unknown>) => {
    const item = [
      { action: 'action:signup:confirm:v1', password_complexity_options: { min_length: 8, character_types: ['lowercase', 'number'] } },
    ];
    if (body.password === undefined) {
      return sealNext(flow, item, 'password_required');
    }
    const password = String(body.password);
    if (password.length < 8 || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
      return sealNext(flow, item, 'invalid_password');
    }
    signups += 1;
    const email = flow.signupEmail ?? 'new@example.com';
    flow.user = { sub: `auth0|demo-new-${signups}`, email, name: email.split('@')[0] ?? email, mfa: false };
    return issueCode(flow);
  };

  const issueCode = (flow: FlowState) => {
    const code = randomBytes(24).toString('base64url');
    codes.set(code, { codeChallenge: flow.codeChallenge, scope: flow.scope, audience: flow.audience, user: flow.user ?? USERS[0]! });
    return json({ authorization_code: code }, 200);
  };

  const token = async (request: Request) => {
    const form = new URLSearchParams(await request.text());
    const authorization = request.headers.get('authorization');
    const basic = authorization?.startsWith('Basic ')
      ? Buffer.from(authorization.slice(6), 'base64').toString().split(':')
      : [];
    const id = form.get('client_id') ?? basic[0];
    const secret = form.get('client_secret') ?? basic[1];
    if (id !== clientId || secret !== clientSecret) {
      return failure('invalid_client', 'Client authentication failed', 401);
    }
    if (form.get('grant_type') !== 'authorization_code') {
      return failure('unsupported_grant_type', undefined, 400);
    }
    if (form.has('redirect_uri')) {
      return failure('invalid_request', 'The demo server expects no redirect_uri, and the SDK sends none', 400);
    }

    const code = codes.get(form.get('code') ?? '');
    codes.delete(form.get('code') ?? '');
    const challenge = createHash('sha256')
      .update(form.get('code_verifier') ?? '')
      .digest('base64url');
    if (!code || challenge !== code.codeChallenge) {
      return failure('invalid_grant', 'Invalid authorization code', 400);
    }

    const now = Math.floor(Date.now() / 1000);
    const idToken = await new SignJWT({ email: code.user.email, email_verified: true, name: code.user.name, nickname: code.user.name.split(' ')[0] })
      .setProtectedHeader({ alg: 'RS256', kid: 'demo-key' })
      .setIssuer(`https://${DEMO_DOMAIN}/`)
      .setAudience(clientId)
      .setSubject(code.user.sub)
      .setIssuedAt(now)
      .setExpirationTime(now + 3600)
      .sign(privateKey);

    return json(
      {
        access_token: `demo-access-${randomBytes(12).toString('hex')}`,
        id_token: idToken,
        ...(code.scope.includes('offline_access') && { refresh_token: `demo-refresh-${randomBytes(12).toString('hex')}` }),
        token_type: 'Bearer',
        expires_in: 86400,
        scope: code.scope,
      },
      200
    );
  };

  return async (input, init) => {
    const request = new Request(input as RequestInfo, init);
    const url = new URL(request.url);

    if (url.host !== DEMO_DOMAIN) {
      return failure('invalid_request', `The demo server only answers ${DEMO_DOMAIN}`, 400);
    }

    switch (`${request.method} ${url.pathname}`) {
      case 'GET /.well-known/openid-configuration':
        return json(
          {
            issuer: `https://${DEMO_DOMAIN}/`,
            authorization_endpoint: `https://${DEMO_DOMAIN}/authorize`,
            token_endpoint: `https://${DEMO_DOMAIN}/oauth/token`,
            jwks_uri: `https://${DEMO_DOMAIN}/.well-known/jwks.json`,
          },
          200
        );
      case 'GET /.well-known/jwks.json':
        return json({ keys: [jwk] }, 200);
      case 'POST /e/authorize':
        return authorize(request);
      case 'POST /oauth/token':
        return token(request);
      default:
        return new Response('Not Found', { status: 404 });
    }
  };
}
