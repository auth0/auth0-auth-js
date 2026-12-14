# Multi-Factor Authentication (MFA)

The `auth0-server-js` SDK supports listing enrolled authenticators, enrolling new ones, challenging, and verifying MFA through the `serverClient.mfa` sub-client.

> [!NOTE]
> MFA support is in Early Access. For background, see the [Auth0 MFA documentation](https://auth0.com/docs/secure/multi-factor-authentication).

> [!IMPORTANT]
> `serverClient.mfa` works with a static `domain` and with a [resolver function](./EXAMPLES.md#resolver-mode) (multi-tenant). In resolver mode, pass the same `storeOptions` to each MFA method so the request resolves the intended tenant. See [Resolver Mode (Multi-Tenant)](#resolver-mode-multi-tenant) for the argument order.

## Table of Contents

- [Setup](#setup)
- [Resolver Mode (Multi-Tenant)](#resolver-mode-multi-tenant)
- [Handling MFA Required](#handling-mfa-required)
- [Listing Authenticators](#listing-authenticators)
- [Enrolling an Authenticator](#enrolling-an-authenticator)
  - [OTP (Authenticator App)](#otp-authenticator-app)
  - [SMS / Voice](#sms--voice)
  - [Email](#email)
- [Challenging an Authenticator](#challenging-an-authenticator)
- [Verifying MFA](#verifying-mfa)
  - [Verify with OTP](#verify-with-otp)
  - [Verify with OOB (SMS / Voice / Email)](#verify-with-oob-sms--voice--email)
  - [Verify with Recovery Code](#verify-with-recovery-code)
- [Session Persistence](#session-persistence)
- [Complete Flow Examples](#complete-flow-examples)
  - [Enrollment Flow](#enrollment-flow)
  - [Challenge Flow](#challenge-flow)
- [Error Handling](#error-handling)

## Setup

Enable MFA in your [Auth0 Dashboard](https://manage.auth0.com) under **Security** > **Multi-factor Auth**, then instantiate `ServerClient` (a static domain is shown here; see [Resolver Mode](#resolver-mode-multi-tenant) for a resolver function):

```ts
import { ServerClient } from '@auth0/auth0-server-js';

const serverClient = new ServerClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
  transactionStore: myTransactionStore,
  stateStore: myStateStore,
});
```

If your server's clock differs from Auth0's, set `clockSkew` or `clockTolerance` (in seconds) on the `ServerClient`, so that the ID token returned by `mfa.verify()` is not refused when it is close to expiry. Neither is set by default. See [Configuring the clock options](./EXAMPLES.md#configuring-the-clock-options).

## Resolver Mode (Multi-Tenant)

When `domain` is a resolver function, each MFA method resolves the tenant per call, the same way `passkey` and `database` do. Pass your per-request `storeOptions` so the resolver can choose the tenant. `verify` also uses it to read and write the session of that tenant, and stamps the resolved domain on it.

The argument order is not the same for every method:

| Method | Shape |
|--------|-------|
| `listAuthenticators`, `enrollAuthenticator`, `challengeAuthenticator` | `(options, requestOptions?, storeOptions?)` |
| `verify` | `(options, storeOptions?, requestOptions?)` |

The first three have taken `requestOptions` second since MFA was released, so `storeOptions` comes third. Pass `undefined` for `requestOptions` when you have none:

```ts
const storeOptions = { request, reply }; // whatever your domain resolver and stores read

const authenticators = await serverClient.mfa.listAuthenticators({ mfaToken }, undefined, storeOptions);

await serverClient.mfa.challengeAuthenticator(
  { mfaToken, challengeType: 'otp', authenticatorId: authenticators[0].id },
  undefined,
  storeOptions
);

await serverClient.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, storeOptions);
```

> [!NOTE]
> Passing `storeOptions` as the second argument of `listAuthenticators`, `enrollAuthenticator` or `challengeAuthenticator` hands it to `requestOptions` instead, and the resolver then receives `undefined`.

In static-domain mode `storeOptions` is not needed for these three methods, so existing calls do not change.

## Handling MFA Required

When `getAccessToken()` triggers an MFA requirement, Auth0 returns an `mfa_required` error. Use the `isMfaRequiredError` type guard to detect this and access the `mfa_token` needed to proceed:

```ts
import { isMfaRequiredError } from '@auth0/auth0-server-js';

try {
  const tokenSet = await serverClient.getAccessToken(storeOptions);
} catch (err) {
  if (isMfaRequiredError(err)) {
    const mfaToken = err.cause.mfa_token; // raw MFA token from Auth0

    const authenticators = await serverClient.mfa.listAuthenticators({ mfaToken });

    if (authenticators.length === 0) {
      // No authenticators enrolled — run the enrollment flow
    } else {
      // Authenticators exist — run the challenge flow
    }
  } else {
    throw err;
  }
}
```

`completePasswordlessDbConnection()` can fail with `mfa_required` as well, when the database connection requires a further factor after the one-time code. It throws a `PasswordlessDbGetTokenError`, `isMfaRequiredError` detects it, and `err.cause.mfa_token` is read the same way. No session is persisted in that case:

```ts
try {
  await serverClient.completePasswordlessDbConnection({ authSession, otp });
} catch (err) {
  if (isMfaRequiredError(err)) {
    const mfaToken = err.cause.mfa_token;
    const authenticators = await serverClient.mfa.listAuthenticators({ mfaToken });
    // ...then run the enrollment or challenge flow below
  } else {
    throw err; // e.g. a wrong or expired one-time code
  }
}
```

`mfa_required` can also come from the login methods. `isMfaRequiredError` detects it on all of them and `err.cause.mfa_token` is read the same way: `passkey.complete()` (a `PasskeyGetTokenError`) and `completePasswordless()` (a `PasswordlessVerifyError`). No session is persisted in that case. Continue with `serverClient.mfa`, in resolver mode passing the same `storeOptions`:

```ts
try {
  await serverClient.completePasswordless(
    { connection: 'email', email: 'user@example.com', verificationCode: '123456' },
    storeOptions
  );
} catch (err) {
  if (isMfaRequiredError(err)) {
    const mfaToken = err.cause.mfa_token;
    const authenticators = await serverClient.mfa.listAuthenticators({ mfaToken }, undefined, storeOptions);
    // ...then challenge and verify as shown below
  }
}
```

> [!NOTE]
> The `mfa_token` accessed via `err.cause.mfa_token` is the **raw** token from Auth0. There is no additional encryption step required before passing it to `serverClient.mfa` methods.

## Listing Authenticators

Retrieve the authenticators the user has already enrolled:

```ts
import { MfaListAuthenticatorsError } from '@auth0/auth0-server-js';

try {
  const authenticators = await serverClient.mfa.listAuthenticators({ mfaToken });

  for (const auth of authenticators) {
    console.log(auth.id);              // e.g. 'totp|dev_abc123'
    console.log(auth.authenticatorType); // 'otp' | 'oob' | 'recovery-code'
    console.log(auth.active);
    // OOB authenticators also expose: auth.oobChannel ('sms' | 'voice' | 'email' | 'auth0')
  }
} catch (err) {
  if (err instanceof MfaListAuthenticatorsError) {
    console.error('Failed to list authenticators:', err.message);
  }
}
```

## Enrolling an Authenticator

### OTP (Authenticator App)

```ts
import { MfaEnrollmentError } from '@auth0/auth0-server-js';

try {
  const enrollment = await serverClient.mfa.enrollAuthenticator({
    mfaToken,
    authenticatorTypes: ['otp'],
  });

  // enrollment is OtpEnrollmentResponse
  console.log(enrollment.barcodeUri); // otpauth://totp/... — render as QR code
  console.log(enrollment.secret);     // base32 secret for manual entry
} catch (err) {
  if (err instanceof MfaEnrollmentError) {
    console.error('Enrollment failed:', err.message);
  }
}
```

### SMS / Voice

```ts
const enrollment = await serverClient.mfa.enrollAuthenticator({
  mfaToken,
  authenticatorTypes: ['oob'],
  oobChannels: ['sms'],       // or ['voice']
  phoneNumber: '+12025551234', // E.164 format
});

// enrollment is OobEnrollmentResponse
console.log(enrollment.oobCode); // save for verify step
```

### Email

```ts
const enrollment = await serverClient.mfa.enrollAuthenticator({
  mfaToken,
  authenticatorTypes: ['oob'],
  oobChannels: ['email'],
  // email is optional — omit to use the user's registered email
});

console.log(enrollment.oobCode);
```

## Challenging an Authenticator

After listing authenticators, initiate a challenge on the selected one:

```ts
import { MfaChallengeError } from '@auth0/auth0-server-js';

try {
  const challenge = await serverClient.mfa.challengeAuthenticator({
    mfaToken,
    challengeType: 'oob',          // or 'otp'
    authenticatorId: 'sms|dev_abc', // from listAuthenticators
  });

  // For OOB challenges: save challenge.oobCode for verify step
  console.log(challenge.oobCode);
  console.log(challenge.bindingMethod); // 'prompt' means user enters a code
} catch (err) {
  if (err instanceof MfaChallengeError) {
    console.error('Challenge failed:', err.message);
  }
}
```

> [!NOTE]
> For OTP authenticators you do not need to call `challengeAuthenticator` — simply prompt the user to open their authenticator app and read the code, then call `verify` directly.

## Verifying MFA

> [!NOTE]
> With the `poppy` option, `verify()` is one of the login methods that run the Poppy check. It can throw a `PoppyError` when a guest is in the browser. See [A browser that already has a login](./EXAMPLES.md#a-browser-that-already-has-a-login).

### Verify with OTP

```ts
import { MfaVerifyError } from '@auth0/auth0-server-js';

try {
  const result = await serverClient.mfa.verify(
    {
      mfaToken,
      factorType: 'otp',
      otp: '123456', // 6-digit code from authenticator app
    },
    storeOptions
  );

  console.log(result.accessToken);
  console.log(result.idToken);
  console.log(result.refreshToken);

  if (result.recoveryCode) {
    // Shown on first enrollment — store it securely for the user
    console.log('Save your recovery code:', result.recoveryCode);
  }
} catch (err) {
  if (err instanceof MfaVerifyError) {
    // Do not log the whole `err.cause`: on a chained `mfa_required` it carries the next `mfa_token`, a credential.
    console.error('Verification failed:', err.message, err.cause?.error);
  }
}
```

### Verify with OOB (SMS / Voice / Email)

```ts
const result = await serverClient.mfa.verify(
  {
    mfaToken,
    factorType: 'oob',
    oobCode: challenge.oobCode,  // from challengeAuthenticator
    bindingCode: '123456',       // code received via SMS / email
  },
  storeOptions
);
```

### Verify with Recovery Code

```ts
const result = await serverClient.mfa.verify(
  {
    mfaToken,
    factorType: 'recovery-code',
    recoveryCode: 'XXXX-XXXX-XXXX',
  },
  storeOptions
);

if (result.recoveryCode) {
  // A new recovery code is issued after the old one is used
  console.log('New recovery code:', result.recoveryCode);
}
```

## Session Persistence

`verify()` always persists the new tokens to the session store after a successful verification — the session is updated automatically following the same pattern as `completeInteractiveLogin`. After calling `verify`, `getSession()` and `getUser()` will reflect the authenticated state:

```ts
await serverClient.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, storeOptions);

const session = await serverClient.getSession(storeOptions);
console.log(session?.user?.sub); // authenticated user
```

To change the session before it is saved, pass a `beforeSessionSaved` hook as the fourth argument. It receives the session and `{ idTokenClaims, authorizationDetails }`; the state it returns is saved exactly as returned, and if it throws, nothing is saved. See [Changing the session before it is saved](./EXAMPLES.md#changing-the-session-before-it-is-saved).

```ts
await serverClient.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, storeOptions, undefined, {
  beforeSessionSaved: (stateData) => ({ ...stateData, user: stateData.user && { sub: stateData.user.sub } }),
});
```

The context of the hook also has `previousStateData`: a copy of the session as it was stored before `verify()`. It is set when `verify()` is a step-up of the session you already have (`origin: 'refresh'`, the default), so the hook can compare with the new state or keep a value the new state would lose. It is `undefined` when `origin` is `'login'`, because a login builds a new session. See [Updating the session after a refresh](./EXAMPLES.md#updating-the-session-after-a-refresh).

### Login or step-up: pass `origin`

`verify()` completes two different things, and the `mfaToken` is sealed, so the SDK cannot tell which one it is. The code that caught the `mfa_required` error knows, so pass it as `origin`:

| `origin` | Auth0 answered `mfa_required` to | What `verify()` saves |
|---|---|---|
| `'login'` | a login method: `completePasswordless()`, `completePasswordlessMagicLink()`, `passkey.getToken()`, `passkey.complete()` or `loginWithCustomTokenExchange()` | The session of a login: this token set goes first, `user`, `sid` and the session start time come from its ID token, and a different user or organization starts a fresh session. |
| `'refresh'` (default) | `getAccessToken()`, which is a step-up of the session you already have | The session keeps its `user`, `sid`, start time and `session_expiry` ceiling. The token set replaces the one saved for the same audience and scope, or is added after the others when there is none. Without an `audience`, the token is stored under the audience of the latest login, as `getAccessToken()` stores a refresh, so pass the `audience` of the `getAccessToken()` call when it had one. |

```ts
try {
  await serverClient.completePasswordless({ connection: 'email', email, verificationCode }, storeOptions);
} catch (error) {
  if (isMfaRequiredError(error)) {
    // Later, once the user has entered the code:
    await serverClient.mfa.verify({ mfaToken: error.cause.mfa_token, factorType: 'otp', otp, origin: 'login' }, storeOptions);
  }
}
```

Without `origin: 'login'`, a login that completes for a user who still has a session keeps that session's old identity, and its token set is added after the others. Because the new refresh token belongs to this login, a later `getAccessToken()` without an audience can then store its token under the wrong audience.

The MFA token does not tell the SDK which audience the login asked for, so `verify()` with `origin: 'login'` stores the token under the client's audience. When the login passed its own `audience` (for example `completePasswordless({ ..., authorizationParams: { audience } })`), keep it with the MFA challenge and pass the same `audience` to `verify()`. When the login asked for no audience although the client has one, pass `audience: undefined`.

After a step-up of `getAccessToken()`, pass `origin: 'refresh'` explicitly. Without `origin` the step-up is only assumed, so the SDK does not carry over the recorded audience of the session's refresh token to the rotated one, and a later `getAccessToken()` without an `audience` can no longer tell that the refresh token belongs to another API.

To target a specific audience when storing the token set, pass `audience` in the verify options:

```ts
await serverClient.mfa.verify(
  {
    mfaToken,
    factorType: 'otp',
    otp: '123456',
    audience: 'https://api.example.com',
  },
  storeOptions
);
```

When the MFA step-up was triggered by `getAccessToken()`, pass the same `scope` you passed to that call. It is not sent to Auth0 (the `mfaToken` already carries the request). The SDK merges it with the configured scope, as `getAccessToken()` does, and saves it with the new token, so the next `getAccessToken()` for the same scope is served from the session instead of refreshing, even when Auth0 granted fewer scopes:

```ts
await serverClient.mfa.verify(
  {
    mfaToken,
    factorType: 'otp',
    otp: '123456',
    audience: 'https://api.example.com',
    scope: 'read:orders', // as in getAccessToken({ audience: 'https://api.example.com', scope: 'read:orders' })
  },
  storeOptions
);
```

If that call used `mergeScopes: false`, pass `mergeScopes: false` to `verify` too. The scope Auth0 issues the token for was set by that `getAccessToken()` call, which sent the `scope` alone; `mergeScopes` on `verify` only makes the SDK save the token under that same key, the `scope` alone. Without it, the token would be saved for the configured scope as well, and a later `getAccessToken()` for the configured scope could be served this narrower token:

```ts
// The step-up came from getAccessToken({ scope: 'transfer:funds', mergeScopes: false })
await serverClient.mfa.verify(
  { mfaToken, factorType: 'otp', otp: '123456', scope: 'transfer:funds', mergeScopes: false },
  storeOptions
);
```

## Complete Flow Examples

### Enrollment Flow

When the user has no authenticators and needs to enroll:

```ts
import { isMfaRequiredError, MfaVerifyError } from '@auth0/auth0-server-js';

async function handleMfaEnrollment(mfaToken: string, storeOptions?: StoreOptions) {
  // 1. Enroll OTP authenticator
  const enrollment = await serverClient.mfa.enrollAuthenticator({
    mfaToken,
    authenticatorTypes: ['otp'],
  });

  // 2. Display QR code to the user (e.g. render enrollment.barcodeUri as a QR image)
  displayQrCode(enrollment.barcodeUri);

  // 3. Collect OTP code from user
  const otp = await promptUserForCode();

  // 4. Verify and persist session
  const result = await serverClient.mfa.verify(
    { mfaToken, factorType: 'otp', otp },
    storeOptions
  );

  if (result.recoveryCode) {
    displayRecoveryCode(result.recoveryCode); // show once, store securely
  }

  return result;
}
```

### Challenge Flow

When the user already has enrolled authenticators:

```ts
async function handleMfaChallenge(mfaToken: string, storeOptions?: StoreOptions) {
  // 1. List enrolled authenticators
  const authenticators = await serverClient.mfa.listAuthenticators({ mfaToken });

  // 2. Select one (or let the user choose)
  const selected = authenticators[0];

  if (selected.authenticatorType === 'otp') {
    // OTP: no challenge needed — prompt directly
    const otp = await promptUserForCode('Enter code from your authenticator app');
    return serverClient.mfa.verify({ mfaToken, factorType: 'otp', otp }, storeOptions);
  }

  // OOB: issue a challenge first
  const challenge = await serverClient.mfa.challengeAuthenticator({
    mfaToken,
    challengeType: 'oob',
    authenticatorId: selected.id,
  });

  const bindingCode = await promptUserForCode('Enter the code you received');

  return serverClient.mfa.verify(
    {
      mfaToken,
      factorType: 'oob',
      oobCode: challenge.oobCode!,
      bindingCode,
    },
    storeOptions
  );
}
```

### Tying it all together

```ts
import { isMfaRequiredError } from '@auth0/auth0-server-js';

async function getAccessTokenWithMfa(storeOptions?: StoreOptions) {
  try {
    return await serverClient.getAccessToken(storeOptions);
  } catch (err) {
    if (!isMfaRequiredError(err)) throw err;

    const mfaToken = err.cause.mfa_token;
    const authenticators = await serverClient.mfa.listAuthenticators({ mfaToken });

    const result =
      authenticators.length === 0
        ? await handleMfaEnrollment(mfaToken, storeOptions)
        : await handleMfaChallenge(mfaToken, storeOptions);

    return result.accessToken;
  }
}
```

This example calls `getAccessToken()` without an `audience`, so it asks for the latest login's audience. When the session holds tokens for several APIs, pass the `audience` (and `scope`) of the API you call, and pass the same `audience` and `scope` to `verify()`. A `TokenByRefreshTokenError` that is not `mfa_required` is rethrown: for example, when the latest login's token has expired and the session's refresh token belongs to another audience, the SDK throws without asking Auth0, so `mfa_required` never comes. Pass `audience` to get a token for a specific API, or have the user log in again (see [Which token is returned without an `audience`](./EXAMPLES.md#which-token-is-returned-without-an-audience)).

## Error Handling

| Error guard / class | Thrown by | How to detect |
|---|---|---|
| `isMfaRequiredError` | `getAccessToken()` (via `TokenByRefreshTokenError`), and `mfa.verify()` when another factor is required (chained MFA, thrown as `MfaVerifyError`) | `isMfaRequiredError(err)` — access `err.cause.mfa_token` (a secret: do not log it) |
| `MfaListAuthenticatorsError` | `mfa.listAuthenticators()` | `err instanceof MfaListAuthenticatorsError` |
| `MfaEnrollmentError` | `mfa.enrollAuthenticator()` | `err instanceof MfaEnrollmentError` |
| `MfaChallengeError` | `mfa.challengeAuthenticator()` | `err instanceof MfaChallengeError` |
| `MfaVerifyError` | `mfa.verify()` | `err instanceof MfaVerifyError` |

`MfaListAuthenticatorsError`, `MfaEnrollmentError`, `MfaChallengeError`, and `MfaVerifyError` all expose a `cause` object with `error` and `error_description` from the Auth0 API response:

```ts
import {
  isMfaRequiredError,
  MfaVerifyError,
  MfaChallengeError,
} from '@auth0/auth0-server-js';

try {
  const tokenSet = await serverClient.getAccessToken(storeOptions);
} catch (err) {
  if (isMfaRequiredError(err)) {
    const mfaToken = err.cause.mfa_token; // proceed with MFA flow
  } else {
    throw err;
  }
}

try {
  await serverClient.mfa.verify({ mfaToken, factorType: 'otp', otp }, storeOptions);
} catch (err) {
  if (err instanceof MfaVerifyError) {
    console.error(err.cause?.error);             // e.g. 'invalid_grant'
    console.error(err.cause?.error_description); // e.g. 'Invalid otp_code.'
  }
}
```
