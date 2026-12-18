import type { CookieHandler, CookieSerializeOptions } from '../store/cookie-handler.js';

/** What a handler sends to the browser, in order. */
export type ReplyOp = { op: 'set'; name: string; value: string } | { op: 'clear'; name: string };

/** The store options of one request: the cookies the browser sent and what is sent back. */
export interface RequestContext {
  request: { cookies: Record<string, string> };
  reply: { ops: ReplyOp[] };
}

/**
 * A cookie handler that meets the CookieHandler contract: a read in the same request sees the writes and deletes made
 * earlier in it. `reply.ops` records what is sent to the browser, in order.
 */
export class ReadAfterWriteCookieHandler implements CookieHandler<RequestContext> {
  setCookie(name: string, value: string, _options?: CookieSerializeOptions, context?: RequestContext): void {
    context!.reply.ops.push({ op: 'set', name, value });
    context!.request.cookies[name] = value;
  }

  getCookie(name: string, context?: RequestContext): string | undefined {
    return context!.request.cookies[name];
  }

  getCookies(context?: RequestContext): Record<string, string> {
    return context!.request.cookies;
  }

  deleteCookie(name: string, context?: RequestContext): void {
    context!.reply.ops.push({ op: 'clear', name });
    delete context!.request.cookies[name];
  }
}

/** A new request that carries the given cookies, as the browser would send them. */
export const newRequest = (cookies: Record<string, string> = {}): RequestContext => ({
  request: { cookies: { ...cookies } },
  reply: { ops: [] },
});

/**
 * The cookies the browser holds after the response: what it sent, then the Set-Cookie and clear calls in order.
 * It matches cookies by name only. A real browser also needs the same Path and Domain to clear a cookie, so this is
 * not a full cookie jar.
 */
export const browserJarAfter = (sent: Record<string, string>, context: RequestContext): Record<string, string> => {
  const jar = { ...sent };
  for (const op of context.reply.ops) {
    if (op.op === 'set') {
      jar[op.name] = op.value;
    } else {
      delete jar[op.name];
    }
  }
  return jar;
};
