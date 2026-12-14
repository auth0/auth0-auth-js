# Connected Accounts

[← All examples](../EXAMPLES.md)

- [Using Connected Accounts](#using-connected-accounts)
    - [Getting an Access Token for the My Account API](#getting-an-access-token-for-the-my-account-api)
    - [Connecting an Account](#connecting-an-account)
    - [Completing the Connection](#completing-the-connection)
    - [Listing Connected Accounts](#listing-connected-accounts)
    - [Deleting a Connected Account](#deleting-a-connected-account)
    - [Using DPoP](#using-dpop)
    - [Error Handling](#error-handling)

## Using Connected Accounts

The SDK provides a Connected Accounts client to let a user connect an account of an external identity provider (for example Google) to their Auth0 user, list the connected accounts and delete one, using the [My Account API](https://auth0.com/docs/manage-users/my-account-api). The client is accessible via the `connectedAccounts` property on the `AuthClient` instance.

Connecting an account is a two-step, redirect-based flow: `connect()` returns a URL to redirect the user to, and `complete()` finishes the connection once the user is back on your `redirectUri`.

### Getting an Access Token for the My Account API

Every call takes an access token for the My Account API. Its audience is available as `authClient.connectedAccounts.audience` (`https://<your domain>/me/`), and the scope depends on the call:

| Call | Scope |
|------|-------|
| `connect()`, `complete()` | `create:me:connected_accounts` |
| `list()` | `read:me:connected_accounts` |
| `delete()` | `delete:me:connected_accounts` |

Request the token for that audience and scope, for example with `getTokenByRefreshToken()`:

```ts
const tokens = await authClient.getTokenByRefreshToken({
  refreshToken,
  audience: authClient.connectedAccounts.audience,
  scope: 'create:me:connected_accounts',
});
```

Ask for the scope of the call you are about to make, for example `read:me:connected_accounts` for `list()` (`readTokens`) and `delete:me:connected_accounts` for `delete()` (`deleteTokens`):

```ts
const readTokens = await authClient.getTokenByRefreshToken({
  refreshToken,
  audience: authClient.connectedAccounts.audience,
  scope: 'read:me:connected_accounts',
});

const deleteTokens = await authClient.getTokenByRefreshToken({
  refreshToken,
  audience: authClient.connectedAccounts.audience,
  scope: 'delete:me:connected_accounts',
});
```

> [!NOTE]
> Getting a token for another audience from a refresh token needs Multi-Resource Refresh Token (MRRT) to be configured for your application in Auth0.

### Connecting an Account

```ts
const { connectUrl, authSession, codeVerifier, state } = await authClient.connectedAccounts.connect({
  accessToken: tokens.accessToken,
  connection: 'google-oauth2',
  redirectUri: 'https://app.example.com/callback',
  // Optional: scopes to request from the identity provider.
  scopes: ['https://www.googleapis.com/auth/calendar.readonly'],
});

// Keep `authSession`, `codeVerifier` and `state` (for example in the user's session or a transaction store),
// then redirect the user to `connectUrl`.
// `expiresIn`, the lifetime of the connect session in seconds, is there when Auth0 sends it.
```

The SDK generates the PKCE code verifier (always `S256`) and the `state`, and returns them. `connect()` throws `ConnectedAccountsConnectError` when the `connect_uri` Auth0 returns is not an `https` URL, also for a tenant you reach over `http` with `allowInsecureRequests`: the user is sent to that URL.

### Completing the Connection

Auth0 redirects the user to your `redirectUri` with a `connect_code` and the `state`. Check that the `state` is the one you kept, then complete the connection:

```ts
const url = new URL(request.url);

if (url.searchParams.get('state') !== state) {
  throw new Error('Unexpected state');
}

const account = await authClient.connectedAccounts.complete({
  accessToken: tokens.accessToken,
  authSession,
  connectCode: url.searchParams.get('connect_code')!,
  redirectUri: 'https://app.example.com/callback',
  codeVerifier,
});

// account: { id, connection, accessType?, scopes?, createdAt?, expiresAt?, orgId? }
```

### Listing Connected Accounts

`list()` returns the connected accounts of the user. It follows the pagination of the My Account API, so every account is returned:

```ts
const accounts = await authClient.connectedAccounts.list({
  accessToken: readTokens.accessToken, // with the `read:me:connected_accounts` scope
});
```

Only `id` and `connection` are always present on an account: the My Account API does not guarantee the other fields. `list()` checks that every account has them; `complete()` returns the account as Auth0 sent it, without that check. `list()` throws `ConnectedAccountsListError`:

- when the server does not end the pagination (it repeats a `next` token, or returns more than 100 pages), instead of returning a partial list;
- when a response is not what `list()` relies on: a body that is not JSON or not an object, `accounts` that is not an array, or an account without a string `id` and `connection`.

### Deleting a Connected Account

```ts
await authClient.connectedAccounts.delete({
  accessToken: deleteTokens.accessToken, // with the `delete:me:connected_accounts` scope
  id: account.id,
});
```

### Using DPoP

When the My Account API access token is DPoP-bound, pass the same key pair that bound it as `dpopKeyPair` in the request options. The request then carries a DPoP proof and the `DPoP` authorization scheme, and a `use_dpop_nonce` response is retried once with the nonce, as for the other requests:

```ts
await authClient.connectedAccounts.connect(
  { accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' },
  { dpopKeyPair }
);
```

A Bearer token sent with the `DPoP` scheme is rejected, so check the `tokenType` of the token response and pass `dpopKeyPair` only when it is `'dpop'`.

### Error Handling

When a request fails or Auth0 rejects it, each call throws its own error class, with the problem details of the My Account API on `cause`. As in the other clients, an error of the OIDC discovery that runs before the first request, and a success response of `connect()` or `complete()` whose body cannot be read, are not wrapped: they propagate as they are. `list()` checks what it relies on in its responses, and throws `ConnectedAccountsListError` for any other.

| Call | Error | `code` |
|------|-------|--------|
| `connect()` | `ConnectedAccountsConnectError` | `connected_accounts_connect_error` |
| `complete()` | `ConnectedAccountsCompleteError` | `connected_accounts_complete_error` |
| `list()` | `ConnectedAccountsListError` | `connected_accounts_list_error` |
| `delete()` | `ConnectedAccountsDeleteError` | `connected_accounts_delete_error` |

```ts
import { ConnectedAccountsConnectError } from '@auth0/auth0-auth-js';

try {
  await authClient.connectedAccounts.connect(options);
} catch (e) {
  if (e instanceof ConnectedAccountsConnectError) {
    console.log(e.statusCode); // HTTP status
    console.log(e.cause?.title, e.cause?.detail); // problem details
    console.log(e.cause?.validation_errors); // field-level errors, when any
  }
}
```

`statusCode`, `headers` (without sensitive ones such as `Set-Cookie`) and the raw `body` are also available on the error.

A response with a `WWW-Authenticate` challenge, for example for an expired or under-scoped token, keeps its problem details, and the `error` of the challenge (`invalid_token`, `insufficient_scope`, `use_dpop_nonce`, ...) is on `cause.error`.

When the request could not be made or got no response (an aborted request, a timeout, a network failure), there is no API response. `cause.error` and `cause.error_description` then carry the name and message of what was thrown, and the error itself is on `originalError`:

```ts
try {
  await authClient.connectedAccounts.connect(options, { signal });
} catch (e) {
  if (e instanceof ConnectedAccountsConnectError && e.originalError) {
    // For example an aborted request: `openid-client` wraps it in a `ClientError` with code `OAUTH_ABORT`.
    console.log(e.cause?.error, e.originalError);
  }
}
```
