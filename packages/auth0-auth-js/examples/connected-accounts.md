# Connected Accounts

[← All examples](../EXAMPLES.md)

- [Using Connected Accounts](#using-connected-accounts)
    - [Prerequisites](#prerequisites)
    - [Getting an Access Token for the My Account API](#getting-an-access-token-for-the-my-account-api)
    - [Connecting an Account](#connecting-an-account)
    - [Completing the Connection](#completing-the-connection)
    - [Listing Connected Accounts](#listing-connected-accounts)
    - [Deleting a Connected Account](#deleting-a-connected-account)
    - [Using DPoP](#using-dpop)
    - [Error Handling](#error-handling)

## Using Connected Accounts

The SDK provides a Connected Accounts client to let a user connect an account of an external identity provider (for example Google) to their Auth0 user, list the connected accounts and delete one, using the [My Account API](https://auth0.com/docs/manage-users/my-account-api). The client is accessible via the `connectedAccounts` property on the `AuthClient` instance.

Connecting an account is a two-step, redirect-based flow: `connect()` returns a URL to redirect the user to, and `complete()` finishes the connection once the user is back on your `redirectUri`. The two steps are two separate HTTP requests, so what `connect()` returns has to be kept on your server until the user comes back.

### Prerequisites

- The user is logged in, and your server has a **refresh token** for them. The user must have logged in with the `offline_access` scope for there to be one. Keep the refresh token on the server (for example in the user's session), never in the browser.
- The My Account API is available on your Auth0 tenant, your application may request its scopes (see the table below), and its refresh token policy lists the My Account API (see the note below).
- The connection (for example `google-oauth2`) is enabled for connected accounts, and the `redirectUri` you pass is one Auth0 accepts for your application.

The exact settings in the Auth0 Dashboard are described in the [My Account API documentation](https://auth0.com/docs/manage-users/my-account-api).

### Getting an Access Token for the My Account API

The My Account API is an API that Auth0 hosts on your tenant. Like any API that Auth0 protects, it only accepts an access token that was issued *for it*: the `audience` of the token (its `aud` claim) must be the identifier of that API, and the token must carry the permission (scope) the call needs. The access token your application got when the user logged in is usually for another API, or only for `/userinfo`, so you ask for a separate one.

`authClient.connectedAccounts.audience` is the identifier of the My Account API: `https://<your domain>/me/`, built from the `domain` you configured (so with a custom domain it is `https://<custom domain>/me/`). The scope depends on the call:

| Call | Scope |
|------|-------|
| `connect()`, `complete()` | `create:me:connected_accounts` |
| `list()` | `read:me:connected_accounts` |
| `delete()` | `delete:me:connected_accounts` |

Ask for the token with the refresh token of the user and the scope of the call you are about to make, for example with `getTokenByRefreshToken()`. The examples on this page use this helper:

```ts
// `refreshToken` is the refresh token of the logged-in user, kept on your server.
async function getMyAccountToken(refreshToken: string, scope: string) {
  return authClient.getTokenByRefreshToken({
    refreshToken,
    audience: authClient.connectedAccounts.audience,
    scope,
  });
}
```

A token can carry several scopes, separated by spaces (`'read:me:connected_accounts delete:me:connected_accounts'`), if you want to use one token for more than one call.

> [!NOTE]
> Getting a token for another audience from a refresh token uses Multi-Resource Refresh Tokens (MRRT): the refresh token policy of your application must list the My Account API audience and the scopes above. See [Using Multi-Resource Refresh Tokens (MRRT)](./tokens.md#using-multi-resource-refresh-tokens-mrrt). An audience that is not in the policy may not make Auth0 fail the request: it can return a token for the default audience instead, which the My Account API rejects as an invalid token.

When refresh token rotation is on, the response can carry a new refresh token. Store it, as the old one stops working. See [Retrieving a Token using a Refresh Token](./tokens.md#retrieving-a-token-using-a-refresh-token).

### Connecting an Account

Start the flow from a route of your application. Keep what `connect()` returns on your server, tied to the logged-in user, and redirect the user to `connectUrl`:

```ts
// GET /accounts/connect/google
const tokens = await getMyAccountToken(refreshToken, 'create:me:connected_accounts');

const { connectUrl, authSession, codeVerifier, state, expiresIn } = await authClient.connectedAccounts.connect({
  accessToken: tokens.accessToken,
  connection: 'google-oauth2',
  redirectUri: 'https://app.example.com/accounts/connect/callback',
  // Optional: scopes to request from the identity provider.
  scopes: ['https://www.googleapis.com/auth/calendar.readonly'],
  // Optional: parameters passed on to the identity provider.
  authorizationParams: { access_type: 'offline' },
});

// `store` is your own server-side storage: a server session, or an encrypted cookie bound to the logged-in user.
await store.save(state, { authSession, codeVerifier }, { expiresInSeconds: expiresIn });

return Response.redirect(connectUrl.href);
```

`connect()` always generates the PKCE code verifier, sends its `S256` challenge, and generates the `state`. You cannot supply your own. `expiresIn` is the lifetime of the connect session in seconds, or `undefined` when Auth0 does not send a number.

`connect()` throws `ConnectedAccountsConnectError` when the `connect_uri` Auth0 returns is not an `https:` URL, because your application redirects the user to it. That includes a tenant you reach over `http` with `allowInsecureRequests`. It also throws when the response has no `auth_session`, no `connect_uri` or no ticket.

> [!WARNING]
> `codeVerifier` and `authSession` are secrets. Keep them on the server, never in the URL or in storage the browser can read, and do not log them. The same goes for the access token.

### Completing the Connection

Auth0 redirects the user to your `redirectUri`, for example `https://app.example.com/accounts/connect/callback?connect_code=...&state=...`. That is a new request, so load what you kept, and get a new token for the My Account API:

```ts
// GET /accounts/connect/callback
const url = new URL(request.url);
const state = url.searchParams.get('state');
const connectCode = url.searchParams.get('connect_code');

// Look the values up by the `state` of the callback and delete them in the same step: they are single-use.
const transaction = state ? await store.take(state) : undefined;
if (!transaction) {
  throw new Error('Unknown or expired state');
}
if (!connectCode) {
  throw new Error('The callback has no connect_code');
}

const tokens = await getMyAccountToken(refreshToken, 'create:me:connected_accounts');

const account = await authClient.connectedAccounts.complete({
  accessToken: tokens.accessToken,
  authSession: transaction.authSession,
  connectCode,
  redirectUri: 'https://app.example.com/accounts/connect/callback',
  codeVerifier: transaction.codeVerifier,
});

// account: { id, connection, accessType?, scopes?, createdAt?, expiresAt?, orgId? }
```

> [!IMPORTANT]
> `complete()` does not receive the `state` and does not check it. Checking it is your job: find what you kept by the `state` of the callback, and reject the callback when nothing was kept for it. That is what stops someone from completing a connection with a callback you did not start. Delete what you kept as soon as you use it, so a callback cannot be replayed.

When the user denies access, or the identity provider fails, the callback may carry an `error` instead of a `connect_code`. This page does not document its exact format: handle a callback without a `connect_code` as a failed connection, as above.

If your application sends other redirects to the same route (for example the callback of the login), tell the two apart. The simplest way is a `redirectUri` of its own for connecting accounts, as in the examples.

### Listing Connected Accounts

`list()` returns the connected accounts of the user. It follows the pagination of the My Account API, so every account is returned:

```ts
const readTokens = await getMyAccountToken(refreshToken, 'read:me:connected_accounts');

const accounts = await authClient.connectedAccounts.list({
  accessToken: readTokens.accessToken,
});
```

Only `id` and `connection` are always present on an account: the My Account API does not guarantee the other fields.

`list()` checks that every account has them. It throws `ConnectedAccountsListError`:

- when the server does not end the pagination (it repeats a `next` token, or returns more than 100 pages), instead of returning a partial list;
- when a response is not what `list()` relies on: a body that is not JSON or not an object (an array counts), `accounts` that is not an array, an account without a string `id` and `connection`, or a `next` that is not a string.

`complete()` does not make that check: it maps the response without looking at it, so `id` and `connection` can be `undefined` there despite their type. Check them before you rely on them.

### Deleting a Connected Account

```ts
const deleteTokens = await getMyAccountToken(refreshToken, 'delete:me:connected_accounts');

await authClient.connectedAccounts.delete({
  accessToken: deleteTokens.accessToken,
  id: account.id,
});
```

A blank `id` throws `ConnectedAccountsDeleteError` before any request is sent.

### Using DPoP

When the My Account API access token is DPoP-bound, pass the same key pair that bound it as `dpopKeyPair` in the request options of the call that uses the token. The request then carries a DPoP proof and the `DPoP` authorization scheme, and a `use_dpop_nonce` response is retried once with the nonce, as for the other requests.

The token has to be requested with that key pair too, and Auth0 can still return a Bearer token (for example when the API does not have DPoP enabled). A Bearer token sent with the `DPoP` scheme is rejected, so check the `tokenType` of the token response, which is lower-cased, and pass `dpopKeyPair` only when it is `'dpop'`:

```ts
// `dpopKeyPair` is the key pair your application uses for DPoP (`RequestOptions.dpopKeyPair`).
const tokens = await authClient.getTokenByRefreshToken(
  {
    refreshToken,
    audience: authClient.connectedAccounts.audience,
    scope: 'create:me:connected_accounts',
  },
  { dpopKeyPair }
);

await authClient.connectedAccounts.connect(
  { accessToken: tokens.accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/accounts/connect/callback' },
  tokens.tokenType === 'dpop' ? { dpopKeyPair } : undefined
);
```

### Error Handling

When a request fails or Auth0 rejects it, each call throws its own error class, with the problem details of the My Account API on `cause`:

| Call | Error | `code` |
|------|-------|--------|
| `connect()` | `ConnectedAccountsConnectError` | `connected_accounts_connect_error` |
| `complete()` | `ConnectedAccountsCompleteError` | `connected_accounts_complete_error` |
| `list()` | `ConnectedAccountsListError` | `connected_accounts_list_error` |
| `delete()` | `ConnectedAccountsDeleteError` | `connected_accounts_delete_error` |

```ts
import { ConnectedAccountsConnectError } from '@auth0/auth0-auth-js';

try {
  await authClient.connectedAccounts.connect({
    accessToken: tokens.accessToken,
    connection: 'google-oauth2',
    redirectUri: 'https://app.example.com/accounts/connect/callback',
  });
} catch (e) {
  if (e instanceof ConnectedAccountsConnectError) {
    console.log(e.message); // the `detail` of the problem details, else its `title`, else the challenge's description
    console.log(e.statusCode); // HTTP status, for example 401 or 403
    console.log(e.cause?.error); // `invalid_token`, `insufficient_scope`, ... when Auth0 sent a `WWW-Authenticate` challenge
    console.log(e.cause?.title, e.cause?.detail); // problem details
    console.log(e.cause?.validation_errors); // field-level errors, when any
  }
}
```

`statusCode`, `headers` (without `Set-Cookie`) and the raw `body` are also available on the error.

When Auth0 answers with a `WWW-Authenticate` challenge, for example a 401 for an expired token or a 403 for a missing scope, `cause.error` and `cause.error_description` hold the `error` of the challenge (`invalid_token`, `insufficient_scope`, `use_dpop_nonce` when the retry failed, ...) and its description, next to the problem details of the body. For another error response, `cause.error` is not set.

When the request could not be made or got no response (an aborted request, a timeout, a network failure, an access token that is empty), there is no API response. `cause.error` and `cause.error_description` then carry the name and message of what was thrown, and the error itself is on `originalError`:

```ts
const controller = new AbortController();

try {
  await authClient.connectedAccounts.connect(
    { accessToken: tokens.accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/accounts/connect/callback' },
    { signal: controller.signal }
  );
} catch (e) {
  if (e instanceof ConnectedAccountsConnectError && e.originalError) {
    // For example an aborted request: `openid-client` wraps it in a `ClientError` with code `OAUTH_ABORT`,
    // and `cause.error` is `'ClientError'`. Tell a cancellation apart with `controller.signal.aborted`.
    console.log(e.cause?.error, e.originalError);
  }
}
```

On a cold discovery cache, the OIDC discovery that runs before the first request is not cancelled by the `signal`.

Two kinds of error are not wrapped and reach you as they were thrown: an error of that OIDC discovery, and a success response of `connect()` or `complete()` whose body is not JSON. `list()` is the exception for the second: it validates its responses, and throws `ConnectedAccountsListError` for a body that is unreadable or unexpected.
