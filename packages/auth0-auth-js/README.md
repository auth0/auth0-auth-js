The `@auth0/auth0-auth-js` library provides API's to interact with Auth0's Authentication Api's from withing JavaScript applications.

It contains methods to build Authorization URLs and Logout URLs, implement Backchannel Logout, verifying a logout token, to request Tokens using the Authorization Code Flow and Refresh Tokens, as well as retrieving a Token for a Connection, and managing Multi-Factor Authentication (MFA).


![Release](https://img.shields.io/npm/v/@auth0/auth0-auth-js)
![Downloads](https://img.shields.io/npm/dw/@auth0/auth0-auth-js)
[![Ask DeepWiki](https://img.shields.io/badge/Ask-DeepWiki-blue)](https://deepwiki.com/auth0/auth0-auth-js)
[![License](https://img.shields.io/:license-mit-blue.svg?style=flat)](https://opensource.org/licenses/MIT)

📚 [Documentation](#documentation) - 🚀 [Getting Started](#getting-started) - 💬 [Feedback](#feedback)

## Documentation

- [Examples](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/EXAMPLES.md) - examples for your different use cases.
- [Docs Site](https://auth0.com/docs) - explore our docs site and learn more about Auth0.

## Getting Started

### 1. Install the SDK

```shell
npm i @auth0/auth0-auth-js
```

This library requires Node.js 20 LTS and newer LTS versions.

### 2. Create the Auth0 SDK client

Create an instance of the `AuthClient`. This instance will be imported and used anywhere we need access to the authentication methods.


```ts
import { AuthClient } from '@auth0/auth0-auth-js';

const authClient = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
});
```

The `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, and `AUTH0_CLIENT_SECRET` can be obtained from the [Auth0 Dashboard](https://manage.auth0.com) once you've created an application.

`domain` can also be an issuer URL with a path, such as `https://myorg.okta.com/oauth2/default`. It is trimmed, and must not contain a query, a fragment, credentials or `/.well-known/` (pass the issuer, not its metadata URL). For local development and tests against a mock server over `http`, set `allowInsecureRequests: true`; do not enable it in production. See [Configuring an issuer URL and local development over http](./examples/configuration.md#configuring-an-issuer-url-and-local-development-over-http).

To put a time limit on each HTTP request the client makes to Auth0, set `httpTimeout` in milliseconds. It is not set by default. See [Configuring a request time limit](./examples/configuration.md#configuring-a-request-time-limit).

If your server's clock differs from Auth0's, set `clockSkew` or `clockTolerance` (in seconds) so ID tokens near expiry are not refused. Neither is set by default. See [Configuring the clock options](./examples/configuration.md#configuring-the-clock-options).

### 3. Build the Authorization URL

Build the URL to redirect the user-agent to to request authorization at Auth0.

```ts
const authClient = new AuthClient({
  // ...
  authorizationParams: {
    redirect_uri: '<AUTH0_REDIRECT_URI>',
  },
  // ...
});

The `AUTH0_REDIRECT_URI` is needed to tell Auth0 what URL to redirect back to after successfull authentication, e.g. `http://localhost:3000/auth/callback`.
```

> [!IMPORTANT]  
> You will need to register the `AUTH0_REDIRECT_URI` in your Auth0 Application as an **Allowed Callback URL** via the [Auth0 Dashboard](https://manage.auth0.com).

In order to build the authorization URL, call `buildAuthorizationUrl()`, and redirect the user to the returned URL.

```ts
const { authorizationUrl, codeVerifier } = await authClient.buildAuthorizationUrl();
```

- `authorizationUrl`: The URL to redirect the user to.
- `codeVerifier`: The code verifier that should be stored and used when exchanging the code for tokens.

### 4. Build the Logout URL

Build the URL to redirect the user-agent to to request logout at Auth0.

```ts
const logoutUrl = await authClient.buildLogoutUrl({
  returnTo: '<AUTH0_LOGOUT_RETURN_URL>',
});
```

> [!IMPORTANT]  
> You will need to register the `AUTH0_LOGOUT_RETURN_URL` in your Auth0 Application as an **Allowed Logout URL** via the [Auth0 Dashboard](https://manage.auth0.com).

The `AUTH0_LOGOUT_RETURN_URL` is needed to tell Auth0 what URL to redirect back to after successfully logging out, e.g. `http://localhost:3000`.

`buildLogoutUrl` also accepts these optional fields:

- `federated`: also log the user out of the upstream identity provider.
- `idTokenHint` or `logoutHint`: the user's ID token, or the `sid` of their Auth0 session. When RP-Initiated Logout is enabled for your tenant, Auth0 asks the user to confirm a logout that carries neither, and ends the session without asking when it carries one. `/v2/logout`, and tenants that turned the prompt off, never ask, so leaving the hint out does not protect a `GET` logout route there. Either way, make sure only the user can trigger your logout route.
- `state`: an opaque value Auth0 sends back to `returnTo` after logout.
- `strategy`: which logout endpoint to use, `'auto'` (default), `'oidc'` or `'v2'`.

`/v2/logout` doesn't take `idTokenHint`, `logoutHint` or `state`, so they're left out of that URL. Read more in [Skipping the logout confirmation prompt](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/logout.md#skipping-the-logout-confirmation-prompt) and [Choosing the logout endpoint](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/logout.md#choosing-the-logout-endpoint).

### 5. Token Exchange

The SDK supports RFC 8693 OAuth 2.0 Token Exchange for first-party on-behalf-of flows, enabling secure token exchanges while preserving user identity.

#### When to Use Which Flow

- **Custom Token Exchange**: Use when you control the subject token format. Common scenarios:
  - Exchanging MCP server tokens for Auth0 tokens
  - Migrating from legacy authentication systems
  - Federating with partner systems using custom token formats
  - Exchanging tokens issued by your own services

- **Access Token Exchange with Token Vault** (via `exchangeToken`): Use when exchanging for external provider's access tokens:
  - Accessing Google APIs with a user's Google token
  - Calling Facebook Graph API with a user's Facebook token
  - Any scenario where Auth0 manages the external provider's refresh tokens in the Token Vault

> **Deprecated:** `getTokenForConnection()` is deprecated. Use `exchangeToken({ connection, subjectToken, subjectTokenType, ... })` instead.

#### Custom Token Exchange Example

> **Note**: In this SDK, Custom Token Exchange currently requires a confidential client. Supported client authentication methods: `client_secret_post`, `private_key_jwt`, and `mTLS` (via `customFetch`). Public clients are not yet supported by this method.

```ts
import { AuthClient } from '@auth0/auth0-auth-js';

const authClient = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
});

// Exchange a custom token (e.g., from an MCP server or legacy system)
// The subjectTokenType identifies your token format (configured in your Token Exchange Profile)
const response = await authClient.exchangeToken({
  subjectTokenType: 'urn:example:custom-token', // Your custom token type URN
  subjectToken: userAccessToken,                 // The token to exchange
  audience: 'https://api.backend.com',
});

// Handle token expiry - check expiresAt and re-exchange when needed
// Note: expiresAt is in seconds, Date.now() is in milliseconds
const tokenIsValid = Math.floor(Date.now() / 1000) < response.expiresAt;
if (!tokenIsValid) {
  // Re-exchange the token or use a refresh token if available
  const refreshed = await authClient.exchangeToken({
    subjectTokenType: 'urn:example:custom-token',
    subjectToken: newSubjectToken,
    audience: 'https://api.backend.com',
  });
}
```

> **Security Note**: Never include PII, secrets, or sensitive data in the `extra` parameter.
> These values may be logged by Auth0 or intermediary systems. Use `extra` only for
> non-sensitive metadata like device IDs, session identifiers, or request context.

Token types are URIs (RFC 8693): `subjectTokenType`, and `actorTokenType` when you send an `actorToken`, must be absolute URIs such as `urn:example:custom-token` or `https://example.com/custom-token`. Each one throws a `TokenExchangeError` before any request, discovery included, when it is blank or not an absolute URI (a scheme, a colon, no whitespace, and parseable as a URL). This is a format check only; Auth0 applies its own rules. So does an `actorToken` that is not a string. `actorTokenType` is required with `actorToken` and is only sent together with it. The response's `expiresIn` is the `expires_in` the server sent, in seconds.

#### Token Vault Example

```ts
import { AuthClient } from '@auth0/auth0-auth-js';

const authClient = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
});

// Exchange an Auth0 access token for an external provider's access token (e.g., Google)
const response = await authClient.exchangeToken({
  connection: 'google-oauth2',
  subjectToken: auth0AccessToken,
  subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
  loginHint: 'user@example.com', // Optional: specify which account when user has multiple
  scope: 'https://www.googleapis.com/auth/calendar.readonly', // Optional: specific scopes
});

// Or exchange an Auth0 refresh token instead
const responseFromRefresh = await authClient.exchangeToken({
  connection: 'google-oauth2',
  subjectToken: auth0RefreshToken,
  subjectTokenType: 'urn:ietf:params:oauth:token-type:refresh_token',
});

// Use the external provider's access token
console.log('External access token:', response.accessToken);
```

<details>
<summary><strong>Migration from deprecated getTokenForConnection()</strong></summary>

```ts
// ❌ Deprecated (still works, but will be removed in v2.0)
const response = await authClient.getTokenForConnection({
  connection: 'google-oauth2',
  accessToken: auth0AccessToken,
  loginHint: 'user@example.com',
});

// ✅ New unified API
const response = await authClient.exchangeToken({
  connection: 'google-oauth2',
  subjectToken: auth0AccessToken,
  subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
  loginHint: 'user@example.com',
});
```

</details>

Learn more: [Custom Token Exchange](https://auth0.com/docs/authenticate/custom-token-exchange) | [Token Vault](https://auth0.com/docs/secure/tokens/token-vault/access-token-exchange-with-token-vault)

### 6. Resource Owner Password Grant

> [!WARNING]  
> This flow should only be used from highly-trusted applications that cannot do redirects. If you can use redirect-based flows from your app, we recommend using the Authorization Code Flow instead.

The SDK supports Resource Owner Password Grant (ROPG) for scenarios where users authenticate by providing their username and password directly:

```ts
const tokenResponse = await authClient.getTokenByPassword({
  username: 'user@example.com',
  password: 'password123',
  realm: 'Username-Password-Authentication', // Optional: database connection name (uses the password-realm grant)
  audience: 'https://api.example.com',        // Optional: API identifier
  scope: 'openid profile email',              // Optional: requested scopes
});

console.log('Access token:', tokenResponse.accessToken);
```

> [!NOTE]
> When `realm` is set, the SDK uses the `http://auth0.com/oauth/grant-type/password-realm` grant type, which your application must have enabled. Without `realm`, the `password` grant type is used and Auth0 authenticates against your tenant's default directory.

For server-side applications, you can pass the end-user's IP address for brute-force protection:

```ts
const tokenResponse = await authClient.getTokenByPassword({
  username: 'user@example.com',
  password: 'password123',
  auth0ForwardedFor: req.ip, // End-user's IP address
});
```

Learn more: [Resource Owner Password Flow](https://auth0.com/docs/api/authentication/resource-owner-password-flow/get-token)

### 7. Multi-Factor Authentication (MFA)

The SDK provides built-in support for managing Multi-Factor Authentication. You can enroll authenticators (OTP, SMS, email), list enrolled authenticators, challenge them for verification, and delete them.

```ts
// Access the MFA client via the authClient.mfa property
const mfaToken = '<mfa_token_from_mfa_error>';

// Enroll an OTP authenticator (Google Authenticator, Auth0, etc.)
const enrollment = await authClient.mfa.enrollAuthenticator({
  authenticatorTypes: ['otp'],
  mfaToken
});

// List all enrolled authenticators
const authenticators = await authClient.mfa.listAuthenticators({ mfaToken });

// Challenge an authenticator
const challenge = await authClient.mfa.challengeAuthenticator({
  challengeType: 'otp',
  mfaToken
});

// Delete an authenticator
await authClient.mfa.deleteAuthenticator({
  authenticatorId: 'totp|dev_abc123',
  mfaToken
});
```

For detailed MFA examples including SMS enrollment, OOB challenges, and more, see the [MFA examples](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/mfa.md).

### 8. Passkeys

The SDK provides native support for passkey-based authentication using the WebAuthn protocol. You can register new passkeys, authenticate with existing passkeys, and exchange passkey credentials for tokens — all without redirect-based flows.

```ts
import { AuthClient, PasskeyGetTokenError } from '@auth0/auth0-auth-js';

const authClient = new AuthClient({
  domain: '<AUTH0_CUSTOM_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  // Required for getTokenByPasskey() (step 3) — it needs a confidential client.
  // register() and challenge() also work with public clients (no secret).
  clientSecret: '<AUTH0_CLIENT_SECRET>',
});

// 1. Register a new passkey (signup) — works with public or confidential clients
const signupChallenge = await authClient.passkey.register({
  email: 'user@example.com',
  name: 'Jane Doe',
});
// Pass signupChallenge.authnParamsPublicKey to navigator.credentials.create()

// 2. Authenticate with an existing passkey (login) — works with public or confidential clients
const loginChallenge = await authClient.passkey.challenge();
// Pass loginChallenge.authnParamsPublicKey to navigator.credentials.get()

// 3. Exchange the serialized credential response for tokens — confidential client only
const tokens = await authClient.passkey.getTokenByPasskey({
  authSession: signupChallenge.authSession,
  credential: serializedCredential,
  audience: 'https://api.example.com',
  scope: 'openid profile email',
});
```

> [!IMPORTANT]
> `getTokenByPasskey()` requires a **confidential client** (`clientSecret`, `clientAssertionSigningKey`, or mTLS); only `register()` and `challenge()` work with public clients. On a confidential client, `register()` and `challenge()` need a `clientSecret` specifically: they accept no other credential, and reject `client_assertion`. Passkeys also require the following prerequisites:
> - A [custom domain](https://auth0.com/docs/customize/custom-domains) configured on your Auth0 tenant (e.g., `auth.example.com`, not `example.auth0.com`). The custom domain serves as the WebAuthn Relying Party (RP) ID, which must match or be a registrable domain suffix of your application's origin.
> - A database connection with the `passkey` authentication method enabled.
> - Your application must be served over HTTPS on a domain that aligns with the configured RP ID.

For detailed passkey examples including credential serialization, all parameter options, and error handling, see the [Passkeys examples](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/passkeys.md).

Learn more: [Passkeys](https://auth0.com/docs/authenticate/database-connections/passkeys) | [Native Passkeys API](https://auth0.com/docs/authenticate/database-connections/passkeys/native-passkeys-api)

### 9. Database Connections (Sign-up & Change Password)

The SDK provides a database client for self-service sign-up and password-change requests against an Auth0 [database connection](https://auth0.com/docs/authenticate/database-connections) (for example `Username-Password-Authentication`). The database client is accessible via the `authClient.database` property.

```ts
import { AuthClient, SignUpError, ChangePasswordError } from '@auth0/auth0-auth-js';

const authClient = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
});

// 1. Register a new user
try {
  const user = await authClient.database.signUp({
    email: 'user@example.com',
    password: 'a-Str0ng-Password!',
    connection: 'Username-Password-Authentication',
    // Optional profile fields: username, givenName, familyName, name, nickname, picture, userMetadata
  });
  console.log(user.id); // normalized identifier; may be undefined if the server omits one
} catch (error) {
  if (error instanceof SignUpError) {
    console.error(error.code, error.message, error.cause); // e.g. 'invalid_password'
  }
}

// 2. Request a password-change email
try {
  const message = await authClient.database.changePassword({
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
> These operations call the `/dbconnections/signup` and `/dbconnections/change_password` endpoints, which are **public** — only `clientId` is sent, never a client secret. They work with both public and confidential clients. `changePassword` returns a **plain-text** confirmation string, not JSON, and never reveals whether the email matches an existing user. Both methods accept an optional per-request `clientId` override.

For detailed examples including all parameter options and error handling, see the [Database Connections examples](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/database-connections.md).

Learn more: [Database Connections](https://auth0.com/docs/authenticate/database-connections) | [Change Users Password](https://auth0.com/docs/api/authentication/database-ad-ldap-passive/change-password)

### 10. Passwordless OTP on Database Connections

For applications using database connections (rather than dedicated passwordless connections), the SDK supports an embedded OTP challenge flow:

```ts
// Step 1: Request an OTP challenge
const challenge = await authClient.passwordless.challengeWithEmail({
  email: 'user@example.com',
  connection: 'my-db-connection',
});

// Step 2: Exchange the OTP for tokens
const tokens = await authClient.passwordless.getTokenByPasswordlessDbConnection({
  authSession: challenge.authSession,
  otp: userEnteredCode,
  scope: 'openid profile',
});
```

Phone OTP is also supported via `challengeWithPhoneNumber`. See the [Passwordless OTP on Database Connections](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/passwordless.md#passwordless-otp-on-database-connections) examples for detailed error handling, MFA integration, and tenant prerequisites.

### 11. Embedded Authorize

Embedded Authorize lets your application show its own sign-in screens while Auth0 decides which steps the user takes (`POST /e/authorize`). There is no redirect to Universal Login. You start a flow, show the step Auth0 asks for, send the user's input, and exchange the final authorization code for tokens:

```ts
import { AuthClient, EMBEDDED_CAPABILITIES } from '@auth0/auth0-auth-js';

const authClient = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>', // a confidential client is required
});

// 1. Start. Keep `codeVerifier` and the latest `authSession` on your server.
let step = await authClient.embedded.authorize({
  connection: 'Username-Password-Authentication',
  capabilities: EMBEDDED_CAPABILITIES, // the actions your screens can show
  scope: 'openid profile email',
});
const { codeVerifier } = step;

// 2. Show `step.next`, then send what the user typed. Each call returns the next step.
let result = await authClient.embedded.identify({
  authSession: step.authSession,
  identifier: 'user@example.com',
  type: 'email',
});
// ...challengeEmail(), verifyOtp(), verifyPassword(), verifyPasskey(), and so on, following `result.next`

// 3. When the flow is finished, Auth0 returns a code. Exchange it right away.
if (result.status === 'code') {
  const tokens = await authClient.embedded.getTokenByCode({ code: result.code, codeVerifier });
}
```

> `authClient.embedded` is stateless: you keep the latest `authSession` (it changes with every step) and the `codeVerifier`. Both are credentials, so keep them on the server and never log them. The application must be a **first-party, confidential** application with Embedded Authorize turned on, on a tenant where the feature is enabled.
>
> Use `authClient.embedded.getTokenByCode()` to finish this flow. `authClient.getTokenByCode()` finishes a redirect login and needs a `redirect_uri`.

See the [Embedded Authorize examples](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/embedded.md) for every step, the reasons and errors, and the security notes.

### 12. More Examples

A full overview of examples can be found in [EXAMPLES.md](https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/EXAMPLES.md).

## Feedback

### Contributing

We appreciate feedback and contribution to this repo! Before you get started, please read the following:

- [Auth0's general contribution guidelines](https://github.com/auth0/open-source-template/blob/master/GENERAL-CONTRIBUTING.md)
- [Auth0's code of conduct guidelines](https://github.com/auth0/open-source-template/blob/master/CODE-OF-CONDUCT.md)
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
  This project is licensed under the MIT license. See the <a href="https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/LICENSE"> LICENSE</a> file for more info.
</p>
