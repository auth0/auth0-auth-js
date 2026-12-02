import { randomBytes, timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const COOKIE = '__csrf';

/**
 * Cross-site request forgery protection for the step routes (double-submit cookie).
 *
 * Anyone who can make the user's browser post to `/login/step` can push input into the user's login, so
 * every state-changing route checks that the form carries the token the cookie holds. A real application
 * can use its framework's CSRF protection instead. The `sameSite: 'lax'` of the SDK's cookies already keeps
 * them from being sent with a cross-site POST, but do not rely on that alone.
 *
 * The token is not signed or tied to a session, which is the simple form of a double-submit cookie. A site on a
 * sibling subdomain that can set cookies for this host can defeat it. For production, sign the token with a secret,
 * or use the CSRF protection of your framework. Behind a proxy that ends TLS, set `app.set('trust proxy', ...)` so
 * that `request.secure` is true and the cookie gets the `Secure` flag.
 */
export function csrf(request: Request, response: Response, next: NextFunction) {
  let token: string | undefined = request.cookies[COOKIE];

  if (!token) {
    token = randomBytes(32).toString('base64url');
    response.cookie(COOKIE, token, { httpOnly: true, sameSite: 'lax', secure: request.secure });
  }

  response.locals.csrfToken = token;

  if (request.method === 'POST') {
    const sent = Buffer.from(String(request.body?._csrf ?? ''));
    const expected = Buffer.from(token);

    if (sent.length !== expected.length || !timingSafeEqual(sent, expected)) {
      return response.status(403).render('error', { title: 'Request refused', message: 'The form has expired. Go back and try again.' });
    }
  }

  next();
}
