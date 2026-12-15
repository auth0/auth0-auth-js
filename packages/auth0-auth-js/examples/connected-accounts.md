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

Connecting an account is a two-step, redirect-based flow: `connect()` returns a URL to redirect the user to, and `complete()` finishes the connection once the user is back on your `redirectUri`. Each step runs in its own HTTP request, so keep `authSession`, `codeVerifier` and `state` on your server until the user comes back.

The examples use two objects of your own application, which are not part of the SDK: `session`, the logged-in user's server-side session in your framework (with `session.id`, `session.refreshToken` and `session.save()`), and `store`, server-side storage scoped to that session.

### Prerequisites

- The user is logged in, and your server has a **refresh token** for them. The user must have logged in with the `offline_access` scope for there to be one. Keep the refresh token on the server (for example in the user's session), never in the browser.
- Your `AuthClient` is a confidential client (`clientSecret`, `clientAssertionSigningKey` or `useMtls`): `getTokenByRefreshToken()` throws `MissingClientAuthError` without one. The `connectedAccounts` calls themselves only need the access token.
- The My Account API is available on your Auth0 tenant, your application is granted the scopes of the table below on it, and your application's refresh token policy includes the My Account API (see the note below).
- The connection (for example `google-oauth2`) has **Offline Access** enabled in its permissions: the documentation of Auth0's nextjs-auth0 SDK lists this as a requirement of Connected Accounts. The `redirectUri` you pass is one Auth0 accepts for your application.

See the [My Account API documentation](https://auth0.com/docs/manage-users/my-account-api) for the Dashboard settings.

### Getting an Access Token for the My Account API

The My Account API is an API that Auth0 hosts on your tenant. Like any API that Auth0 protects, it only accepts an access token that was issued *for it*: the `audience` of the token (its `aud` claim) must be the identifier of that API, and the token must carry the permission (scope) the call needs. The access token your application got when the user logged in is usually for another API, or only for `/userinfo`, so you ask for a separate one.

`authClient.connectedAccounts.audience` is the audience to request: `https://<your domain>/me/`, built from the `domain` you configured. The scope depends on the call:

| Call | Scope |
|------|-------|
| `connect()`, `complete()` | `create:me:connected_accounts` |
| `list()` | `read:me:connected_accounts` |
| `delete()` | `delete:me:connected_accounts` |

Ask for the token with the refresh token of the user and the scope of the call you are about to make, for example with `getTokenByRefreshToken()`. The examples on this page use this helper:

```ts
// `session` is the logged-in user's server-side session in your framework. It holds their refresh token.
async function getMyAccountToken(session: Session, scope: string, requestOptions?: RequestOptions) {
  const tokens = await authClient.getTokenByRefreshToken(
    {
      refreshToken: session.refreshToken,
      audience: authClient.connectedAccounts.audience,
      scope,
    },
    requestOptions
  );

  // When refresh token rotation is on, the response can carry a new refresh token: store it, and use it from then on.
  if (tokens.refreshToken) {
    session.refreshToken = tokens.refreshToken;
    await session.save();
  }

  return tokens;
}
```

A token can carry several scopes, separated by spaces (`'read:me:connected_accounts delete:me:connected_accounts'`), if you want to use one token for more than one call. See also [Retrieving a Token using a Refresh Token](./tokens.md#retrieving-a-token-using-a-refresh-token).

> [!NOTE]
> Getting a token for another audience from a refresh token uses Multi-Resource Refresh Tokens (MRRT): your application's refresh token policy must include the My Account API audience. See [Using Multi-Resource Refresh Tokens (MRRT)](./tokens.md#using-multi-resource-refresh-tokens-mrrt). The documentation of Auth0's nextjs-auth0 SDK says that for an audience that is not in the policy, Auth0 does not fail the refresh: it returns a token for the default audience, which is not a token for the My Account API.

### Connecting an Account

Start the flow from a route of your application. Keep what `connect()` returns on your server, in the session of the logged-in user, and redirect the user to `connectUrl`:

```ts
// GET /accounts/connect/google
const tokens = await getMyAccountToken(session, 'create:me:connected_accounts');

const { connectUrl, authSession, codeVerifier, state, expiresIn } = await authClient.connectedAccounts.connect({
  accessToken: tokens.accessToken,
  connection: 'google-oauth2',
  redirectUri: 'https://app.example.com/accounts/connect/callback',
  // Optional: scopes to request from the identity provider.
  scopes: ['https://www.googleapis.com/auth/calendar.readonly'],
  // Optional: parameters passed on to the identity provider, for example a hint to pre-select the account.
  authorizationParams: { login_hint: 'alice@example.com' },
});

// Server-side storage of your own, scoped to the user's session (or an encrypted, HttpOnly cookie).
await store.save(session.id, state, { authSession, codeVerifier }, { expiresInSeconds: expiresIn ?? 600 });

return Response.redirect(connectUrl.href);
```

`connect()` always generates the PKCE code verifier, sends its `S256` challenge, and generates the `state`. You cannot supply your own. `expiresIn` is the lifetime of the connect session in seconds, or `undefined` when Auth0 does not send a number: use a short lifetime of your own then.

`connect()` throws `ConnectedAccountsConnectError` when the `connect_uri` Auth0 returns is not an `https:` URL, because your application redirects the user to it. This also applies to a tenant reached over `http` with `allowInsecureRequests`. It also throws when the response has no `auth_session`, no `connect_uri` or no `connect_params.ticket`. These errors have no `statusCode` and no `cause`.

> [!WARNING]
> `codeVerifier`, `authSession`, the access token and the refresh token are secrets. Keep them on the server, never in the URL or in storage the browser can read, and do not log them. Use a fixed `redirectUri` (do not build it from the request's `Host` header), and check a connection, scopes or `authorizationParams` that come from the request against an allowlist.

### Completing the Connection

Auth0 redirects the user to your `redirectUri`, for example `https://app.example.com/accounts/connect/callback?connect_code=...&state=...`. That is a new request, so load what you kept, and get a My Account API token again:

```ts
// GET /accounts/connect/callback
if (!session) {
  throw new Error('No logged-in user');
}

const url = new URL(request.url);
const state = url.searchParams.get('state');
const connectCode = url.searchParams.get('connect_code');

// Look up what you kept for this state in the logged-in user's session, and delete it in the same step.
const transaction = state ? await store.take(session.id, state) : undefined;
if (!transaction) {
  throw new Error('Unknown or expired state');
}
if (!connectCode) {
  throw new Error('The callback has no connect_code');
}

const tokens = await getMyAccountToken(session, 'create:me:connected_accounts');

const account = await authClient.connectedAccounts.complete({
  accessToken: tokens.accessToken,
  authSession: transaction.authSession,
  connectCode,
  redirectUri: 'https://app.example.com/accounts/connect/callback',
  codeVerifier: transaction.codeVerifier,
});

// account: { id, connection, accessType?, scopes?, createdAt?, expiresAt?, orgId? }
```

Pass `complete()` the same `redirectUri` you passed to `connect()`.

> [!IMPORTANT]
> `complete()` does not receive the `state` and does not check it: that is your job. Reject the callback when no user is logged in, or when nothing was kept for its `state` in that user's session. That is what stops a callback someone else started (their `state` and `connect_code` in a link) from being completed with your user's token. Delete what you kept when you look it up, before you call `complete()`, so a callback cannot be replayed. The callback is a redirect from Auth0, so your session cookie must be sent on it: use `SameSite=Lax`, not `Strict`.

`complete()` maps the response without checking it, so `id` and `connection` can be `undefined` there despite their type. Check them before you rely on them. To get a token for the connected account later, see [Retrieving a Token for a Connection](./tokens.md#retrieving-a-token-for-a-connection).

What the callback carries when the user denies access or the identity provider fails is not verified here: treat a callback without a `connect_code` as a failed connection, as above, and do not render its query parameters unescaped.

If the same route also receives other callbacks (for example the login callback), tell them apart. The simplest way is a `redirectUri` of its own for connecting accounts, as in the examples.

### Listing Connected Accounts

`list()` returns the connected accounts of the user. It follows the pagination of the My Account API, so every account is returned:

```ts
const readTokens = await getMyAccountToken(session, 'read:me:connected_accounts');

const accounts = await authClient.connectedAccounts.list({
  accessToken: readTokens.accessToken,
});
```

On an account from `list()`, `id` and `connection` are always strings (`list()` checks them); the other fields are optional. `list()` throws `ConnectedAccountsListError`:

- when the server does not end the pagination (it repeats a `next` token, or returns more than 100 pages), instead of returning a partial list;
- when a response is not what `list()` relies on: a body that is not a JSON object (an array is rejected too), `accounts` that is not an array, an account without a string `id` and `connection`, or a `next` that is not a string.

### Deleting a Connected Account

```ts
const deleteTokens = await getMyAccountToken(session, 'delete:me:connected_accounts');

await authClient.connectedAccounts.delete({
  accessToken: deleteTokens.accessToken,
  id: '<id of an account from list()>',
});
```

A blank `id` throws `ConnectedAccountsDeleteError` before any request is sent.

### Using DPoP

When the My Account API access token is DPoP-bound, pass the same key pair that bound it as `dpopKeyPair` in the request options of every call that uses the token (`connect()`, `complete()`, `list()` and `delete()`). The request then carries a DPoP proof and the `DPoP` authorization scheme, and a `use_dpop_nonce` response is retried once with the nonce, as for the other requests.

The token has to be requested with that key pair too, and the authorization server may still issue a Bearer token ([RFC 9449 §5](https://www.rfc-editor.org/rfc/rfc9449#section-5)). Pass `dpopKeyPair` only when the `tokenType` of the token response (lower-cased) is `'dpop'`. A DPoP-bound token is only accepted with a proof for the key it is bound to ([§7.1](https://www.rfc-editor.org/rfc/rfc9449#section-7.1)), and a resource server that accepts both schemes must reject a DPoP-bound token sent as a Bearer token ([§7.2](https://www.rfc-editor.org/rfc/rfc9449#section-7.2)). A Bearer token is bound to no key, so do not send it with the `DPoP` scheme.

```ts
// `dpopKeyPair` is the key pair your application uses for DPoP (`RequestOptions.dpopKeyPair`).
const tokens = await getMyAccountToken(session, 'create:me:connected_accounts', { dpopKeyPair });

await authClient.connectedAccounts.connect(
  { accessToken: tokens.accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/accounts/connect/callback' },
  tokens.tokenType === 'dpop' ? { dpopKeyPair } : undefined
);
```

### Error Handling

When a request fails or Auth0 rejects it, each call throws its own error class, with the problem details of the My Account API on `cause`. There is no common exported base class: check the class of the call, or the `code`:

| Call | Error | `code` |
|------|-------|--------|
| `connect()` | `ConnectedAccountsConnectError` | `connected_accounts_connect_error` |
| `complete()` | `ConnectedAccountsCompleteError` | `connected_accounts_complete_error` |
| `list()` | `ConnectedAccountsListError` | `connected_accounts_list_error` |
| `delete()` | `ConnectedAccountsDeleteError` | `connected_accounts_delete_error` |

Getting the access token can fail too: `getTokenByRefreshToken()` throws `TokenByRefreshTokenError`. For `mfa_required`, see [Handling the MFA Required Response](./mfa.md#handling-the-mfa-required-response).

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
    console.log(e.message); // `detail`, else `title`, else the challenge's `error_description`, else a generic message
    console.log(e.statusCode); // HTTP status; `undefined` when there was no response or the SDK rejected the response itself
    console.log(e.cause?.error); // the challenge's `error` (`invalid_token`, ...), see below
    console.log(e.cause?.title, e.cause?.detail); // problem details
    console.log(e.cause?.validation_errors); // field-level errors, when any
  }
}
```

`statusCode`, `headers` (without `Set-Cookie`) and the raw `body` are also available on the error.

When the response has a `WWW-Authenticate` header, whatever its status (for example a 401 `invalid_token` or a 403 `insufficient_scope` challenge, as in [RFC 6750 §3.1](https://www.rfc-editor.org/rfc/rfc6750#section-3.1)), `cause.error` and `cause.error_description` hold the `error` of the challenge (`invalid_token`, `insufficient_scope`, `use_dpop_nonce` when the retry failed, ...) and its description, next to the problem details of the body. A challenge without an `error` leaves `cause.error` unset, and so does another error response.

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

If the SDK still has to run OIDC discovery when the call starts, the `signal` does not cancel it: the call waits for it (bounded by `httpTimeout`) and then throws the abort error.

Errors raised before the request is sent, while the SDK resolves its configuration (OIDC discovery, client authentication such as an unreadable `clientAssertionSigningKey`, the `useMtls` endpoint check), reach you as they were thrown. So does a success response of `connect()` or `complete()` whose body is not JSON or is `null`. `list()` validates its responses and throws `ConnectedAccountsListError` instead.
