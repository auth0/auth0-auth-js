The `@auth0/auth0-server-js` library allows for implementing user authentication in web applications on a JavaScript runtime.

Using this SDK as-is in your application may not be trivial, as it is designed to be used as a building block for building framework-specific authentication SDKs.

![Release](https://img.shields.io/npm/v/@auth0/auth0-server-js)
![Downloads](https://img.shields.io/npm/dw/@auth0/auth0-server-js)
[![Ask DeepWiki](https://img.shields.io/badge/Ask-DeepWiki-blue)](https://deepwiki.com/auth0/auth0-auth-js)
[![License](https://img.shields.io/:license-mit-blue.svg?style=flat)](https://opensource.org/licenses/MIT)

📚 [Documentation](#documentation) - 🚀 [Getting Started](#getting-started) - 💬 [Feedback](#feedback)

## Documentation

- [Examples](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-server-js/EXAMPLES.md) - examples for your different use cases.
- [Docs Site](https://auth0.com/docs) - explore our docs site and learn more about Auth0.

## Getting Started

- [1. Install the SDK](#1-install-the-sdk)
- [2. Create the Auth0 SDK client](#2-create-the-auth0-sdk-client)
- [3. Configuring the Store](#3-configuring-the-store)
  - [Stateless Store](#stateless-store)
  - [Stateful Store](#stateful-store)
- [4. Add login to your Application (interactive)](#4-add-login-to-your-application-interactive)
- [5. Add logout to your application](#5-add-logout-to-your-application)
- [6. Database Connections (Sign-up & Change Password)](#6-database-connections-sign-up--change-password)
- [7. Anonymous Sessions](#7-anonymous-sessions)
- [8. Passkeys](#8-passkeys)
- [9. Personal agents in the browser (Poppy, beta)](#9-personal-agents-in-the-browser-poppy-beta)

### 1. Install the SDK

```shell
npm i @auth0/auth0-server-js
```

This library requires Node.js 20 LTS and newer LTS versions.

### 2. Create the Auth0 SDK client

Create an instance of the `ServerClient`. This instance will be imported and used anywhere we need access to the authentication methods.

```ts
import { ServerClient } from '@auth0/auth0-server-js';

const auth0 = new ServerClient<StoreOptions>({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
  authorizationParams: {
    redirect_uri: '<AUTH0_REDIRECT_URI>',
  },
});
```

The `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, and `AUTH0_CLIENT_SECRET` can be obtained from the [Auth0 Dashboard](https://manage.auth0.com) once you've created an application. **This application must be a `Regular Web Application`**.
The `AUTH0_REDIRECT_URI` is needed to tell Auth0 what URL to redirect back to after successful authentication, e.g. `http://localhost:3000/auth/callback`. Your application needs to handle this endpoint and call the SDK's `completeInteractiveLogin(url: string)` to finish the authentication process. See below for more information.

For an issuer with a path, such as `https://myorg.okta.com/oauth2/default`, set `keepDomainPath: true`. For local development and tests against a mock server over `http`, set `allowInsecureRequests: true`; do not enable it in production. See [Configuring an issuer URL and local development over http](./EXAMPLES.md#configuring-an-issuer-url-and-local-development-over-http).

To put a time limit on each HTTP request the SDK makes to Auth0, set `httpTimeout` in milliseconds. It is not set by default. See [Configuring a request time limit](./EXAMPLES.md#configuring-a-request-time-limit).

If your server's clock differs from Auth0's, set `clockSkew` or `clockTolerance` (in seconds) so ID tokens near expiry are not refused. Neither is set by default. See [Configuring the clock options](./EXAMPLES.md#configuring-the-clock-options).


### 3. Configuring the Store

The `auth0-server-js` SDK comes with a built-in store for both transaction and state data, however **it's required to provide it a CookieHandler implementation** that fits your use-case.
The goal of `auth0-server-js` is to provide a flexible API that allows you to use any storage mechanism you prefer, but is mostly designed to work with cookie and session-based storage kept in mind.

The SDK methods accept an optional `storeOptions` object that can be used to pass additional options to the storage methods, such as Request / Response objects, allowing to control cookies in the storage layer.

For Web Applications, this may come down to a Stateless or Statefull session storage system.

#### Stateless Store

In a stateless storage solution, the entire session data is stored in the cookie. This is the simplest form of storage, but it has some limitations, such as the maximum size of a cookie.

The implementation may vary depending on the framework of choice, here is an example using Fastify:


```ts
import { FastifyReply, FastifyRequest } from 'fastify';
import { CookieSerializeOptions } from '@fastify/cookie';
import { 
  AbstractStateStore,
  AbstractTransactionStore,
  ServerClient,
  StateData,
  TransactionData
} from '@auth0/auth0-server-js';

export interface StoreOptions {
  request: FastifyRequest;
  reply: FastifyReply;
}

export class FastifyCookieHandler implements CookieHandler<StoreOptions> {
  setCookie(
    name: string,
    value: string,
    options?: CookieSerializeOptions,
    storeOptions?: StoreOptions
  ): void {
    // Handle storeOptions being undefined if needed.
    storeOptions!.reply.setCookie(name, value, options || {});
  }

  getCookie(name: string, storeOptions?: StoreOptions): string | undefined {
    // Handle storeOptions being undefined if needed.
    return storeOptions!.request.cookies?.[name];
  }

  getCookies(storeOptions?: StoreOptions): Record<string, string> {
    // Handle storeOptions being undefined if needed.
    return storeOptions!.request.cookies as Record<string, string>;
  }

  deleteCookie(name: string, storeOptions?: StoreOptions): void {
    // Handle storeOptions being undefined if needed.
    storeOptions!.reply.clearCookie(name);
  }
}

const auth0 = new ServerClient<StoreOptions>({
  transactionStore: new CookieTransactionStore({ secret: options.secret }, new FastifyCookieHandler()),
  stateStore: new StatelessStateStore({ secret: options.secret }, new FastifyCookieHandler()),
});
```

#### Stateful Store

In stateful storage, the session data is stored in a server-side storage mechanism, such as a database. This allows for more flexibility in the size of the session data, but requires additional infrastructure to manage the storage.
The session is identified by a unique identifier that is stored in the cookie, which the storage would read in order to retrieve the session data from the server-side storage.


The implementation may vary depending on the framework of choice, here is an example using Fastify:

```ts
import type { FastifyReply, FastifyRequest } from "fastify";
import { CookieSerializeOptions } from '@fastify/cookie';
import { 
  AbstractStateStore,
  LogoutTokenClaims,
  ServerClient,
  StateData,
} from '@auth0/auth0-server-js';

export interface StoreOptions {
  request: FastifyRequest;
  reply: FastifyReply;
}

export class FastifyCookieHandler implements CookieHandler<StoreOptions> {
  setCookie(
    name: string,
    value: string,
    options?: CookieSerializeOptions,
    storeOptions?: StoreOptions,
  ): void {
    // Handle storeOptions being undefined if needed.
    storeOptions!.reply.setCookie(name, value, options || {});
  }

  getCookie(name: string, storeOptions?: StoreOptions): string | undefined {
    // Handle storeOptions being undefined if needed.
    return storeOptions!.request.cookies?.[name];
  }

  getCookies(storeOptions?: StoreOptions): Record<string, string> {
    // Handle storeOptions being undefined if needed.
    return storeOptions!.request.cookies as Record<string, string>;
  }

  deleteCookie(name: string, storeOptions?: StoreOptions): void {
    // Handle storeOptions being undefined if needed.
    storeOptions!.reply.clearCookie(name);
  }
}

const auth0 = new ServerClient<StoreOptions>({
  transactionStore: new CookieTransactionStore({ secret: options.secret }, new FastifyCookieHandler()),
  stateStore: new StatefulStateStore({ secret: options.secret }, new FastifyCookieHandler()),
});

```

Note that `storeOptions` is optional in the SDK's methods, but required when wanting to interact with the framework to set cookies. Here's how to pass the `storeOptions` to `startInteractiveLogin()` in a Fastify application:

```ts
fastify.get('/auth/login', async (request, reply) => {
  const storeOptions = { request, reply };
  const authorizationUrl = await auth0Client.startInteractiveLogin({}, storeOptions);

  reply.redirect(authorizationUrl.href);
});
```

Because storage systems in Web Applications are mostly cookie-based, the `storeOptions` object is used to pass the `request` and `reply` (in the case of Fastify, as per the example) objects to the storage methods, allowing to control cookies in the storage layer. It's expected to pass this to every interaction with the SDK.

### 4. Add login to your Application (interactive)

Before using redirect-based login, ensure the `authorizationParams.redirect_uri` is configured when initializing the SDK:

```ts
const auth0 = new ServerClient<StoreOptions>({
  // ...
  authorizationParams: {
    redirect_uri: '<AUTH0_REDIRECT_URI>',
  },
  // ...
});
```

The `redirect_uri` must be an absolute URL.

If you need to compute an absolute redirect URI per request (for example, in multi-domain deployments), pass `authorizationParams.redirect_uri` to `startInteractiveLogin` to override the configured default.

> [!IMPORTANT]  
> You will need to register the `AUTH0_REDIRECT_URI` in your Auth0 Application as an **Allowed Callback URLs** via the [Auth0 Dashboard](https://manage.auth0.com):

In order to add login to any application, call `startInteractiveLogin()`, and redirect the user to the returned URL.

The implementation will vary based on the framework being used, but here is an example of what this would look like in Fastify:

```ts
fastify.get('/auth/login', async (request, reply) => {
  const authorizationUrl = await auth0Client.startInteractiveLogin({
    // The redirect_uri can also be configured here.
    authorizationParams: {
      redirect_uri: '<AUTH0_REDIRECT_URI>',
    },
  }, { request, reply });

  reply.redirect(authorizationUrl.href);
});
```

Once the user has succesfully authenticated, Auth0 will redirect the user back to the provided `authorizationParams.redirect_uri` which needs to be handled in the application.
The implementation will vary based on the framework used, but what needs to happen is:

- register an endpoint that will handle the configured `authorizationParams.redirect_uri`.
- call the SDK's `completeInteractiveLogin(url)`, passing it the full URL, including query parameters.

Here is an example of what this would look like in Fastify, with `authorizationParams.redirect_uri` configured as `http://localhost:3000/auth/callback`:

```ts
fastify.get('/auth/callback', async (request, reply) => {
  await auth0Client.completeInteractiveLogin(new URL(request.url, options.appBaseUrl), { request, reply });

  reply.redirect('/');
});
```

To change the session before it is saved, pass a `beforeSessionSaved` hook to `completeInteractiveLogin()`, to `getAccessToken()` or to any other method that saves a session. The hook receives the session and a context object. On a refresh (`getAccessToken()`, `requestSessionTransferToken()`, or an MFA step-up of the same session with `mfa.verify()`), the context also carries `previousStateData`: a copy of the session as it was stored before. It is `undefined` on every login, which builds a new session. See [Changing the session before it is saved](./EXAMPLES.md#changing-the-session-before-it-is-saved) and [Updating the session after a refresh](./EXAMPLES.md#updating-the-session-after-a-refresh).

### 5. Add logout to your application

In order to log the user out of your application, as well as from Auth0, you can call the SDK's `logout()` method, and redirect the user to the returned URL.

```ts
fastify.get('/auth/logout', async (request, reply) => {
  const logoutUrl = await auth0Client.logout({ returnTo: '<RETURN_TO>' }, { request, reply });

  reply.redirect(logoutUrl.href);
});
```

> [!IMPORTANT]  
> You will need to register the `RETURN_TO` in your Auth0 Application as an **Allowed Logout URLs** via the [Auth0 Dashboard](https://manage.auth0.com):

By default, `logout()` adds no hint to the returned URL, so when RP-Initiated Logout is enabled, Auth0 asks the user to confirm the logout. Set the `hint` option to `'id_token_hint'` to send the session's ID token, or to `'logout_hint'` to send its `sid`, so Auth0 can end its session without asking. Read more in [Skipping the logout confirmation prompt](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-server-js/EXAMPLES.md#skipping-the-logout-confirmation-prompt).

> [!IMPORTANT]  
> With a hint, Auth0 ends its session without asking the user, so only pass `hint` from a route that only the user can trigger. The safest way is a `POST` request with CSRF protection. On a `GET` route like the one above, only send the hint when `Sec-Fetch-Site` is `same-origin` or `none`, `Sec-Fetch-Mode` is `navigate` and `Sec-Fetch-Dest` is `document`, and keep the default for every other request, so that Auth0 keeps asking.

### 6. Database Connections (Sign-up & Change Password)

The `ServerClient` exposes a `database` sub-client with `signUp` and `changePassword` for self-service registration and password-reset requests against an Auth0 [database connection](https://auth0.com/docs/authenticate/database-connections). These are **pure passthrough** operations to the underlying Authentication API — they do **not** read or write the session/state store, so no store options are required for the operation itself.

```ts
import { ServerClient, SignUpError, ChangePasswordError } from '@auth0/auth0-server-js';

// Register a new user
try {
  const user = await auth0Client.database.signUp({
    email: 'user@example.com',
    password: 'a-Str0ng-Password!',
    connection: 'Username-Password-Authentication',
    // Optional profile fields: username, givenName, familyName, name, nickname, picture, userMetadata
  });
  console.log(user.id); // normalized identifier; may be undefined if the server omits one
} catch (error) {
  if (error instanceof SignUpError) {
    console.error(error.code, error.message, error.cause);
  }
}

// Request a password-change email
try {
  const message = await auth0Client.database.changePassword({
    email: 'user@example.com', // or `username: 'jane'` for username-only connections
    connection: 'Username-Password-Authentication',
    // Optional: organization
  });
  console.log(message); // plain-text confirmation from the server
} catch (error) {
  if (error instanceof ChangePasswordError) {
    console.error(error.code, error.message);
  }
}
```

> [!IMPORTANT]
> These call the public `/dbconnections/*` endpoints, which send only `clientId` (never a client secret). `changePassword` resolves to a **plain-text** confirmation string. Neither method reads or writes the session/state store, so you can call them outside an authenticated request context. Domain selection is separate from session state: in static mode the constructor-configured `domain` is used, and in resolver (multi-tenant) mode the `domain` resolver still runs per call — pass `storeOptions` so it can select the intended tenant.

For full options and error handling, see the [auth0-auth-js Database Connections examples](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/database-connections.md) (the underlying database client is identical) and the runnable [`examples/database-conns`](https://github.com/auth0/auth0-auth-js/tree/main/examples/database-conns) sample.

### 7. Anonymous Sessions

The `ServerClient` exposes an `anonymous` sub-client that gives a visitor an identity, and an access token for your API, before they log in. Configure an `anonymousStore` to switch it on:

```ts
import { StatelessAnonymousStore, ServerClient } from '@auth0/auth0-server-js';

const auth0 = new ServerClient<StoreOptions>({
  // ...
  anonymousStore: new StatelessAnonymousStore({ secret: options.secret }, new FastifyCookieHandler()),
});

// Give the visitor an anonymous identity and a token for your API.
const tokenSet = await auth0.anonymous.createSession(
  { audience: '<AUTH0_AUDIENCE>', metadata: { campaign: 'summer-sale' } },
  { request, reply }
);

// Later requests reuse the cached token, or mint a new one when it expired.
const { accessToken } = await auth0.anonymous.getAccessToken({ audience: '<AUTH0_AUDIENCE>' }, { request, reply });
```

The anonymous session is kept in its own store, so `getSession()` and `getUser()` keep returning `undefined` until the visitor really logs in.

Call `createSession()` only once `auth0.anonymous.getSession()` shows the visitor has no session yet. `getAccessToken()` serves cached tokens and only calls Auth0 when there is no cached token for the requested audience and scope, or when the cached one has expired or is within `tokenRefreshBuffer` seconds of expiring.

Logging in and logging out both end the anonymous session for you. Every login method drops it once the user session is written, and `auth0.logout()` clears it as well. Read `auth0.anonymous.getSession()` **before** you complete the login when you need the anonymous `sub` to merge data into the user's account, or set `clearAnonymousSessionOnLogin: false` to keep the session and clear it yourself.

> [!NOTE]
> Anonymous Sessions are in Early Access and have to be enabled on your tenant.

> [!NOTE]
> `startInteractiveLogin()` automatically links an active anonymous session to the user at login via a Session Transfer Ticket. For login methods that do not go through `/authorize` (`passkey.complete()`, `passkey.getToken()`, `completePasswordless()`, `loginBackchannel()`, and similar), the link is unavailable — do the merge in your own application with the anonymous `sub`.

For the full API, the store options, the clearing behaviour and the details on linking an anonymous session to the user created at login, see the [Anonymous Sessions section in EXAMPLES.md](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-server-js/EXAMPLES.md#anonymous-sessions).

### 8. Passkeys

The `ServerClient` exposes a `passkey` sub-client to sign up and log in users with passkeys (WebAuthn). A passkey flow takes two requests: one that starts it, and one that completes it with the credential from the browser. In between, the SDK keeps the flow, including the Auth0 `authSession`, in the Transaction Store.

```ts
// Start a signup, or a login with `auth0.passkey.startLogin()`, and return the result to the browser.
const { authnParamsPublicKey, verificationRequired } = await auth0.passkey.startSignup(
  { email: 'user@example.com' },
  { request, reply }
);

// The browser passes `authnParamsPublicKey` to `navigator.credentials.create()` (`navigator.credentials.get()`
// for a login) and sends the serialized credential back, together with the one-time codes Auth0 sent to the
// identifiers in `verificationRequired`, if any. Exchange the credential for tokens and create the session:
await auth0.passkey.complete({ credential, verification }, { request, reply });
```

The lower-level `passkey.register()`, `passkey.challenge()` and `passkey.getToken()` keep no flow state and leave the `authSession` to your application. Use them only when you need to keep the flow yourself.

For the dashboard setup, identifier verification, error handling and how the two sets of methods differ, see the [Passkeys section in EXAMPLES.md](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-server-js/EXAMPLES.md#login-and-signup-using-passkeys).

### 9. Personal agents in the browser (Poppy, beta)

A Personal Agent is an AI assistant that acts for a person. With [Poppy](https://personalagentprotocol.org/docs/1.0/spec#web-browsing), the Personal Agent Protocol, it can use your website in a browser of its own: the browser joins the agent's Poppy Session, and Auth0 sends it through your login route. The SDK turns that login into a **guest**, who has not signed in and is never returned by `getSession()` or `getUser()`, or into the **signed-in session** of the person the agent acts for, with the agent named in the `act` claim. Both end at a deadline that no read extends, and a new login starts a new deadline. The one exception is the same guest logging in again after its access token has expired: it gets a new token and keeps the creation time and the deadline of its first join (the deadline can only get earlier). The SDK does not yet see a sign-out or a disconnect that happens elsewhere.

A guest and a person never share a browser. A guest join ends the session of a person. The specification says a join should not, but an agent's browser must never act with an account the agent was not approved for. While a guest is there, a person's login is refused with a `PoppyError` (`poppy_sign_in_required`). Every login method runs this check before it writes a session. `logout()` also drops the guest, and for a guest, or a browser with no session, it returns a `/v2/logout` URL (see [Logging out](./EXAMPLES.md#logging-out)).

This is opt-in and in beta: nothing changes until you pass the `poppy` option. It is written against Poppy 1.0. Your config is the `poppy.json` that `auth0 poppy config` writes. It is passed as it is and served as it is written, so a member that this package does not know yet is served too. The tests use signed test tokens and a fake Auth0 and do not run against a live tenant, so what Auth0 does is described as designed and is not yet proven end to end.

```ts
import {
  CookieTransactionStore,
  ServerClient,
  StatelessPoppyGuestStore,
  StatelessStateStore,
} from '@auth0/auth0-server-js';

const auth0 = new ServerClient<StoreOptions>({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
  // For a signed-in join, `audience` has to be the API of the agent's token (see "The audience of your login route" in EXAMPLES.md).
  authorizationParams: { redirect_uri: '<AUTH0_REDIRECT_URI>', audience: '<API_IDENTIFIER>' },
  transactionStore: new CookieTransactionStore({ secret }, new FastifyCookieHandler()),
  stateStore: new StatelessStateStore({ secret }, new FastifyCookieHandler()),
  poppy: {
    config: poppyConfig, // the parsed poppy.json that `auth0 poppy config` writes, passed as it is
    guestStore: new StatelessPoppyGuestStore({ secret }, new FastifyCookieHandler()),
  },
});

// On a request: does a person or an agent's browser make it?
const context = await auth0.poppy.getContext(storeOptions);

if (context.kind === 'agent') {
  // `state` is 'guest' for a guest and 'signed_in' for a signed-in agent.
  // `act` is the act claim of the ID token as Auth0 sent it: `act.sub` is the agent. `key` names the Session.
  console.log(context.state, context.act.sub, context.key);
}
```

A login that Poppy refuses throws a `PoppyError`, and nothing is stored. Check `error.code` against `PoppyErrorCode`: `invalid_poppy_guest` (the ID token looks like a guest's but is not valid), `invalid_poppy_agent` (the ID token holds a Poppy Session that is not well formed), `poppy_guest_not_supported` (a guest login on a method other than the redirect callback) and `poppy_sign_in_required` (a guest is in the browser, and the login is neither a signed-in agent's, a new guest's, nor the same guest coming back from a silent login or after its access token has expired). An app usually answers with a 403. `error.reason` is for logs only.

Your login route calls `auth0.poppy.parseLoginInitiation(url, { appOrigin })` on the request. A `target_link_uri` becomes `returnTo` only when the request has an `iss` that is the issuer of your config, once, and the URL is on `appOrigin`. A request with no `iss` is a normal login and gets no `returnTo`.

A request with an `iss` that is empty, repeated or another value is refused: the method throws an `IssuerValidationError`, with a fixed message, and logs nothing. Answer `400` and start no login. `iss` and `target_link_uri` are never in the `authorizationParams` it returns.

For the discovery files, the login route, the callback and the rules for each kind of visitor, see the [Poppy section in EXAMPLES.md](./EXAMPLES.md#personal-agent-protocol-poppy).

## Feedback

### Contributing

We appreciate feedback and contribution to this repo! Before you get started, please read the following:

- [Auth0's general contribution guidelines](https://github.com/auth0/open-source-template/blob/master/GENERAL-CONTRIBUTING.md)
- [Auth0's code of conduct guidelines](https://github.com/auth0/auth0-auth-js/blob/main/CODE-OF-CONDUCT.md)
- [This repo's contribution guide](https://github.com/auth0/auth0-auth-js/blob/main/CONTRIBUTING.md)

### Raise an issue

To provide feedback or report a bug, please [raise an issue on our issue tracker](https://github.com/auth0/auth0-auth-js/issues).

## Vulnerability Reporting

Please do not report security vulnerabilities on the public GitHub issue tracker. The [Responsible Disclosure Program](https://auth0.com/responsible-disclosure-policy) details the procedure for disclosing security issues.

## What is Auth0?

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://cdn.auth0.com/website/sdks/logos/auth0_dark_mode.png" width="150">
    <source media="(prefers-color-scheme: light)" srcset="https://cdn.auth0.com/website/sdks/logos/auth0_light_mode.png" width="150">
    <img alt="Auth0 Logo" src="https://cdn.auth0.com/website/sdks/logos/auth0_light_mode.png" width="150">
  </picture>
</p>
<p align="center">
  Auth0 is an easy to implement, adaptable authentication and authorization platform. To learn more checkout <a href="https://auth0.com/why-auth0">Why Auth0?</a>
</p>
<p align="center">
  This project is licensed under the MIT license. See the <a href="https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-server-js/LICENSE"> LICENSE</a> file for more info.
</p>
