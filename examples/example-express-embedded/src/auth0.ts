import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import {
  CookieTransactionStore,
  EmbeddedAuthorizeError,
  MissingRequiredArgumentError,
  MissingTransactionError,
  ServerClient,
  SessionExpiredError,
  StatelessStateStore,
  TokenByCodeError,
} from '@auth0/auth0-server-js';
import type {
  EmbeddedCapability,
  EmbeddedDeliveryMethod,
  EmbeddedResult,
  NextAction,
  PasskeyCredentialResponse,
} from '@auth0/auth0-server-js';
import { csrf } from './csrf.js';
import { createDemoAuth0, DEMO_CONNECTION, DEMO_DOMAIN, DEMO_ENROLL_USER, DEMO_MFA_USER, DEMO_USER } from './demo-auth0.js';
import { logError, logStep } from './log.js';
import { messageFor, toScreen } from './screens.js';
import { ExpressCookieHandler } from './store/express-cookie-handler.js';
import type { StoreOptions } from './types.js';

export interface Auth0ExpressOptions {
  /** Empty: run against the built-in demo server instead of a tenant. */
  domain: string;
  clientId: string;
  clientSecret: string;
  appBaseUrl: string;
  sessionSecret: string;
  /** The name of the database connection to sign in with. */
  connection: string;
}

// Augment the core Request type (Express 5 moved Request to express-serve-static-core).
declare module 'express-serve-static-core' {
  interface Request {
    auth0Client: ServerClient<StoreOptions>;
  }
}

/** Where a one-time code can be sent again: the step to call and what it needs. */
interface Resend {
  step: 'challengeEmail' | 'challengePhone';
  index: number;
  deliveryMethod?: EmbeddedDeliveryMethod;
}

/**
 * The messages the login page can show for a failure. The notice cookie holds the key, not the text, so a cookie
 * that someone else set cannot put its own words on the page.
 */
const MESSAGES = {
  expired: 'Your sign-in expired. Please start again.',
  used: 'That step was already used, or your sign-in expired. Please continue here.',
  stale: 'That did not work. If this login is open in another tab, reload this page. Otherwise check what you typed.',
  unreachable: 'We could not reach the sign-in service. Please try again.',
  incomplete: 'We could not finish signing you in. Please start again.',
  notApproved: 'The login was not approved. Please start again.',
  stopped: 'The login could not be completed. Please start again.',
  sessionEnded: 'Your session ended before the login finished. Please sign in again.',
  enrollmentDropped: 'The setup was not finished. Choose how to set up your second factor again.',
} as const;

type MessageKey = keyof typeof MESSAGES;

/** What the next page shows, kept for one redirect: the reason of the last step, and where to resend a code. */
interface Notice {
  reason?: string;
  message?: MessageKey;
  resend?: Resend;
}

/**
 * The actions this application has a screen for. Auth0 offers only these, and the defaults of the SDK grow with
 * new releases, so a production application lists its own. A passkey needs a custom domain, so the demo server
 * does not offer it.
 */
const capabilities = (demo: boolean): EmbeddedCapability[] => [
  'action:identify:email:v1',
  'action:identify:phone:v1',
  'action:identify:username:v1',
  'action:challenge:email:v1',
  'action:challenge:phone:v1',
  'action:challenge:push:v1',
  'action:verify:otp:v1',
  'action:verify:password:v1',
  ...(demo ? [] : (['action:verify:passkey:v1'] as const)),
  'action:verify:oob:v1',
  'action:verify:recovery-code:v1',
  'action:confirm:recovery-code:v1',
  // Enrollment: each factor needs its start and its finish action (`confirm:totp`, `verify:otp`, `verify:oob`).
  'action:enroll:totp:v1',
  'action:confirm:totp:v1',
  'action:enroll:phone:v1',
  'action:enroll:push:v1',
  'action:enroll:recovery-code:v1',
  'action:signup:v1',
  'action:signup:confirm:v1',
];

const NOTICE_COOKIE = '__embedded_notice';

/** The items that start an enrollment. `enroll:recovery-code` is not one: Auth0 asks for it after the first one. */
const ENROLL_OFFERS: ReadonlySet<string> = new Set(['action:enroll:totp:v1', 'action:enroll:phone:v1', 'action:enroll:push:v1']);
const isEnrollOffer = (item: NextAction) => ENROLL_OFFERS.has(item.action);

/** While an enrollment waits, `next` has its finish item first, then the enroll offers again. */
const enrollmentWaits = (next: NextAction[] | undefined) =>
  !!next && next.some(isEnrollOffer) && next.some((item) => !isEnrollOffer(item));

/**
 * The answer to a step sent while an enrollment waited has only the enroll offers and no `reason`: Auth0 dropped
 * the enrollment, and the user picks a factor again. (The first offer looks the same, so check what waited.)
 */
const enrollmentDropped = (before: NextAction[] | undefined, result: EmbeddedResult) =>
  enrollmentWaits(before) && result.status === 'next' && !result.reason && result.next.every(isEnrollOffer);

/*
 * Whether the stored step offers this delivery method. Auth0 answers another one with `invalid_request`, and with
 * replay protection on that uses up the step, so the example checks before it sends.
 */
const challengeOffers = (next: NextAction[], index: number, method: EmbeddedDeliveryMethod) =>
  next.some(
    (item) => item.action === 'action:challenge:phone:v1' && item.index === index && item.deliveryMethods.includes(method)
  );
const enrollmentOffers = (next: NextAction[], method: EmbeddedDeliveryMethod) =>
  next.some((item) => item.action === 'action:enroll:phone:v1' && item.deliveryMethods.includes(method));

const isResend = (value: unknown): value is Resend => {
  const resend = value as Resend | null;
  return (
    typeof resend === 'object' &&
    resend !== null &&
    (resend.step === 'challengeEmail' || resend.step === 'challengePhone') &&
    Number.isInteger(resend.index) &&
    (resend.deliveryMethod === undefined || resend.deliveryMethod === 'text' || resend.deliveryMethod === 'voice')
  );
};

/** The text fields of a posted form. A JSON body could carry objects or arrays: only strings are kept. */
const textFields = (body: unknown): Record<string, string | undefined> =>
  Object.fromEntries(
    Object.entries(typeof body === 'object' && body !== null ? body : {}).filter(
      (entry): entry is [string, string] => typeof entry[1] === 'string'
    )
  );

export async function auth0(options: Auth0ExpressOptions) {
  const demo = !options.domain;
  const callbackPath = '/auth/callback';

  const client = new ServerClient<StoreOptions>({
    domain: demo ? DEMO_DOMAIN : options.domain,
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    ...(demo && {
      customFetch: await createDemoAuth0({
        clientId: options.clientId,
        clientSecret: options.clientSecret,
        onOneTimeCode: (email, code) => console.log(`[demo] one-time code for ${email}: ${code}`),
      }),
    }),
    authorizationParams: {
      redirect_uri: new URL(callbackPath, options.appBaseUrl).toString(),
      scope: 'openid profile email offline_access',
    },
    // The login in progress, including Auth0's auth_session, lives in the transaction store. With
    // CookieTransactionStore that is a few encrypted cookies, see "Choosing a Transaction Store" in the
    // auth0-server-js EXAMPLES.md. A server-side store keeps them off the browser.
    transactionStore: new CookieTransactionStore({ secret: options.sessionSecret }, new ExpressCookieHandler()),
    stateStore: new StatelessStateStore({ secret: options.sessionSecret }, new ExpressCookieHandler()),
  });

  // @ts-expect-error TypeScript does not like `new express.Router()`; every example does this
  const router = new express.Router();

  router.use((request: Request, _response: Response, next: NextFunction) => {
    request.auth0Client = client;
    next();
  });

  // The notice is plain JSON in an unsigned cookie, so anything that is not what this code wrote is ignored, and
  // the page shows only the fixed texts of `MESSAGES` and `messageFor()`.
  const readNotice = (request: Request, response: Response): Notice => {
    const raw = request.cookies[NOTICE_COOKIE];
    if (!raw) {
      return {};
    }
    response.clearCookie(NOTICE_COOKIE);
    try {
      const notice: unknown = JSON.parse(raw);
      if (typeof notice !== 'object' || notice === null || Array.isArray(notice)) {
        return {};
      }
      const { reason, message, resend } = notice as Record<string, unknown>;
      return {
        ...(typeof reason === 'string' && { reason }),
        ...(typeof message === 'string' && Object.hasOwn(MESSAGES, message) && { message: message as MessageKey }),
        ...(isResend(resend) && { resend }),
      };
    } catch {
      return {};
    }
  };

  /** Keeps what the next page shows, for one redirect. */
  const setNotice = (request: Request, response: Response, notice: Notice) => {
    response.cookie(NOTICE_COOKIE, JSON.stringify(notice), {
      httpOnly: true,
      sameSite: 'lax',
      secure: request.secure,
      maxAge: 60_000,
    });
  };

  const redirectToLogin = (request: Request, response: Response, notice: Notice = {}) => {
    setNotice(request, response, notice);
    response.redirect('/login');
  };

  // The login page. It shows what Auth0 offers now, or the start button when no login is in progress. It
  // reads the stored login, so a page reload shows the same step again.
  router.get('/login', csrf, async (request: Request, response: Response) => {
    const store = { request, response };
    const next = await client.embedded.getNext(store);
    const notice = readNotice(request, response);

    // The page can show a new recovery code or an enrollment QR code: do not let a browser or a proxy keep it.
    response.set('Cache-Control', 'no-store');
    response.render('login', {
      demo,
      demoUser: DEMO_USER,
      demoMfaUser: DEMO_MFA_USER,
      demoEnrollUser: DEMO_ENROLL_USER,
      screen: next ? toScreen(next) : undefined,
      message: notice.message ? MESSAGES[notice.message] : messageFor(notice.reason),
      resend: notice.resend,
    });
  });

  // Starts a login, or starts over: it replaces the login in progress.
  router.post('/login/start', csrf, async (request: Request, response: Response) => {
    try {
      const result = await client.embedded.authorize(
        { connection: demo ? DEMO_CONNECTION : options.connection, capabilities: capabilities(demo) },
        { request, response }
      );
      logStep('authorize', result);
      response.redirect('/login');
    } catch (error) {
      handleFailure('authorize', error, request, response);
    }
  });

  /** The "send again" button after a code was sent, from the step that sent it or the form that came back. */
  const resendOf = (step: string, body: Record<string, string | undefined>): { resend?: Resend } => {
    const sender = step === 'challengeEmail' || step === 'challengePhone' ? step : body.resendStep;
    const index = Number(step === 'challengeEmail' || step === 'challengePhone' ? body.index : body.resendIndex);
    const method = step === 'challengePhone' ? body.deliveryMethod : body.resendDeliveryMethod;

    if ((sender !== 'challengeEmail' && sender !== 'challengePhone') || !Number.isInteger(index)) {
      return {};
    }
    return {
      resend: {
        step: sender,
        index,
        ...(sender === 'challengePhone' && { deliveryMethod: method === 'voice' ? 'voice' : 'text' }),
      },
    };
  };

  // One route, one SDK call per request.
  router.post('/login/step', csrf, async (request: Request, response: Response) => {
    const store = { request, response };
    const body = textFields(request.body);
    const e = client.embedded;
    // Codes are digits only: remove the spaces an authenticator app shows ("123 456").
    const otp = (body.otp ?? '').replace(/\s/g, '');
    const deliveryMethod: EmbeddedDeliveryMethod = body.deliveryMethod === 'voice' ? 'voice' : 'text';
    const steps: Record<string, () => Promise<EmbeddedResult>> = {
      identify: () =>
        e.identify(
          { identifier: body.identifier ?? '', type: body.type === 'username' || body.type === 'phone' ? body.type : 'email' },
          store
        ),
      challengeEmail: () => e.challengeEmail({ index: Number(body.index) }, store),
      challengePhone: () => e.challengePhone({ index: Number(body.index), deliveryMethod }, store),
      challengePush: () => e.challengePush({ index: Number(body.index) }, store),
      // Also finishes a phone enrollment (`type: 'oob'`).
      verifyOtp: () => e.verifyOtp({ otp, type: body.otpType === 'totp' ? 'totp' : 'oob' }, store),
      verifyPassword: () => e.verifyPassword({ password: body.password ?? '' }, store),
      verifyRecoveryCode: () => e.verifyRecoveryCode({ code: body.code ?? '' }, store),
      confirmRecoveryCode: () => e.confirmRecoveryCode(store),
      enrollTotp: () => e.enrollTotp(store),
      confirmTotp: () => e.confirmTotp({ otp }, store),
      enrollPhone: () => e.enrollPhone({ phone: body.phone ?? '', deliveryMethod }, store),
      enrollPush: () => e.enrollPush(store),
      enrollRecoveryCode: () => e.enrollRecoveryCode(store),
      signup: () => e.signup(store),
      // An empty password is the same as none: the connection decides whether it needs one.
      confirmSignup: () => e.confirmSignup({ password: body.password }, store),
    };

    const step = body.step ?? '';
    if (!Object.hasOwn(steps, step)) {
      return response.status(400).render('error', { title: 'Bad request', message: 'Unknown step.' });
    }

    try {
      // The stored step, before this one: getNext() sends no request. It tells whether an enrollment waited, and
      // which delivery methods are offered.
      const before = await e.getNext(store);
      const refused =
        before !== undefined &&
        ((step === 'challengePhone' && !challengeOffers(before, Number(body.index), deliveryMethod)) ||
          (step === 'enrollPhone' && !enrollmentOffers(before, deliveryMethod)));
      if (refused) {
        return redirectToLogin(request, response, { message: 'stale' }); // this page is out of date
      }

      const result = await steps[step]!();
      logStep(step, result);

      if (result.status === 'authenticated') {
        return response.redirect('/profile');
      }

      // After a code was sent, keep where it went so the page can offer "send again".
      redirectToLogin(request, response, {
        reason: result.reason,
        ...(enrollmentDropped(before, result) && { message: 'enrollmentDropped' }),
        ...resendOf(step, body),
      });
    } catch (error) {
      handleFailure(step, error, request, response);
    }
  });

  // The page that waits for a push calls this, one request at a time, `pollInMs` after the last answer.
  router.post('/login/poll', csrf, async (request: Request, response: Response) => {
    try {
      const before = await client.embedded.getNext({ request, response });
      const result = await client.embedded.verifyOob({ request, response });
      logStep('verifyOob', result);

      if (result.status === 'authenticated') {
        return response.json({ done: true });
      }

      // Wait as long as Auth0 says. When the waiting item is gone from the list, the login moved on: show it. For
      // a push enrollment that can be `enrollment_expired`, or a dropped enrollment: /login says so.
      const waiting = result.next.find((item) => item.action === 'action:verify:oob:v1');
      if (waiting) {
        return response.json({ done: false, pollInMs: waiting.pollInMs });
      }
      const dropped = enrollmentDropped(before, result);
      if (result.reason || dropped) {
        setNotice(request, response, { reason: result.reason, ...(dropped && { message: 'enrollmentDropped' }) });
      }
      return response.json({ done: false, reload: true });
    } catch (error) {
      logError('verifyOob', error);
      if (error instanceof EmbeddedAuthorizeError) {
        // `invalid_grant`: two polls overlapped. `invalid_request`: this page is out of date (the login moved on in
        // another tab). Either way the stored login is kept, so show what is stored.
        if (error.error === 'invalid_grant' || error.error === 'invalid_request') {
          return response.json({ done: false, reload: true });
        }
        if (error.isRetryable) {
          return response.json({ done: false }); // a server error or a rate limit: poll again later
        }
      }
      // The user denied the push, it expired, the login is gone, or the final exchange failed: stop polling, and
      // tell the user on /login.
      const notice = noticeFor(error);
      if (notice) {
        setNotice(request, response, notice);
        return response.status(409).json({ done: true, failed: true });
      }
      return response.status(500).json({ done: true, failed: true });
    }
  });

  // The options of the passkey item, for the browser. `getNext()` returns them again after a reload.
  router.get('/login/passkey/options', async (request: Request, response: Response) => {
    for (const item of (await client.embedded.getNext({ request, response })) ?? []) {
      if (item.action === 'action:verify:passkey:v1') {
        response.set('Cache-Control', 'no-store');
        return response.json({ authnParamsPublicKey: item.authnParamsPublicKey });
      }
    }
    response.status(404).end();
  });

  router.post('/login/passkey', csrf, async (request: Request, response: Response) => {
    try {
      const result = await client.embedded.verifyPasskey(
        { credential: request.body?.credential as PasskeyCredentialResponse },
        { request, response }
      );
      logStep('verifyPasskey', result);
      if (result.status === 'next') {
        // `invalid_passkey` gives a fresh challenge: /login says so and shows the passkey button again.
        setNotice(request, response, { reason: result.reason });
      }
      return response.json({ status: result.status === 'authenticated' ? 'complete' : 'next' });
    } catch (error) {
      // An older credential (another tab), a missing or unreadable one: nothing reached Auth0, show the page again.
      // A TypeError can also be a bug in this code, so everything is logged.
      logError('verifyPasskey', error);
      if (error instanceof MissingTransactionError || error instanceof MissingRequiredArgumentError || error instanceof TypeError) {
        return response.status(400).json({ status: 'restart' });
      }
      if (error instanceof EmbeddedAuthorizeError && error.isRetryable) {
        return response.status(503).json({ status: 'retry' });
      }
      const notice = noticeFor(error, 'stopped');
      if (notice) {
        setNotice(request, response, notice);
        return response.status(403).json({ status: 'failed' });
      }
      return response.status(500).json({ status: 'failed' });
    }
  });

  /**
   * The message for a failure that stops the login, or nothing for an error that is not one of them. The cases are
   * the "Handling errors" table of the EXAMPLES.md.
   */
  const noticeFor = (error: unknown, stopped: MessageKey = 'notApproved'): Notice | undefined => {
    if (error instanceof MissingTransactionError) {
      return { message: 'expired' }; // never started, or expired
    }
    if (error instanceof TokenByCodeError) {
      return { message: 'incomplete' };
    }
    if (error instanceof SessionExpiredError) {
      return { message: 'sessionEnded' };
    }
    if (error instanceof EmbeddedAuthorizeError) {
      // The stored login is kept after these two, and the others end it.
      return { message: error.error === 'invalid_grant' ? 'used' : error.error === 'invalid_request' ? 'stale' : stopped };
    }
    return undefined;
  };

  /**
   * What each error means for the user, as in the "Handling errors" table of the EXAMPLES.md.
   */
  const handleFailure = (step: string, error: unknown, request: Request, response: Response) => {
    logError(step, error);

    if (error instanceof MissingTransactionError) {
      return redirectToLogin(request, response, { message: 'expired' });
    }
    if (error instanceof EmbeddedAuthorizeError) {
      // These two are about a step of a login in progress. A start that is refused is a setup problem instead.
      if (step !== 'authorize' && error.error === 'invalid_grant') {
        // A double submit or a second tab used the same step, or the login expired. The SDK left the stored login
        // alone, so `/login` shows the step that the first request produced, or the start screen if nothing is stored.
        return redirectToLogin(request, response, { message: 'used' });
      }
      if (step !== 'authorize' && error.error === 'invalid_request') {
        // An identifier in a wrong format, or an action Auth0 does not offer now (this page is out of date). The
        // login is kept: show it again.
        return redirectToLogin(request, response, { message: 'stale' });
      }
      if (error.isRetryable) {
        // The same step can be tried again: a server error, a tenant-wide rate limit, a network failure.
        return redirectToLogin(request, response, { message: 'unreachable' });
      }
      const message =
        error.error === 'too_many_requests' || error.reason === 'too_many_wrong_otp_attempts'
          ? 'Too many attempts. Please wait a while and try again.'
          : error.error === 'feature_disabled'
            ? 'Embedded sign-in is not turned on for this tenant.'
            : step === 'authorize'
              ? 'Auth0 refused to start the sign-in. The server log says why: a tenant flag, an application setting or the connection name (AUTH0_CONNECTION).'
              : 'We cannot sign you in here.';
      return response.status(403).render('error', { title: 'Sign-in stopped', message, showRedirect: !demo });
    }
    if (error instanceof TokenByCodeError || error instanceof SessionExpiredError) {
      return redirectToLogin(request, response, noticeFor(error));
    }
    return response.status(500).render('error', { title: 'Something went wrong', message: 'Please try again.' });
  };

  // The fallback for what the screens cannot show: a normal redirect login. A tenant with Embedded Authorize
  // supports it too. Not available with the built-in demo server.
  router.get('/login/redirect', async (request: Request, response: Response) => {
    if (demo) {
      return response.status(404).render('error', { title: 'Not available', message: 'The demo server has no login page.' });
    }
    const url = await client.startInteractiveLogin({ appState: { returnTo: '/profile' } }, { request, response });
    response.redirect(url.href);
  });

  router.get(callbackPath, async (request: Request, response: Response) => {
    const { appState } = await client.completeInteractiveLogin<{ returnTo: string } | undefined>(
      new URL(request.url, options.appBaseUrl),
      { request, response }
    );
    response.redirect(appState?.returnTo ?? '/');
  });

  router.get('/profile', csrf, async (request: Request, response: Response) => {
    const store = { request, response };
    const user = await client.getUser(store);
    if (!user) {
      return response.redirect('/login');
    }
    response.render('profile', { isLoggedIn: true, user });
  });

  // A POST route with CSRF protection, so another site cannot log the user out.
  router.post('/logout', csrf, async (request: Request, response: Response) => {
    const logoutUrl = await client.logout({ returnTo: options.appBaseUrl }, { request, response });
    // An embedded login leaves no Auth0 session in the browser, but the "Other ways to log in" link makes a normal
    // login that does. So against a tenant this goes through Auth0's logout, and `returnTo` must be an Allowed Logout
    // URL of the application. The demo server has no logout page.
    response.redirect(demo ? '/' : logoutUrl.href);
  });

  return router;
}
