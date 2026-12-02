# Embedded Authorize

[← All examples](../EXAMPLES.md)

- [How it works](#how-it-works)
- [Before you start](#before-you-start)
- [Starting a flow](#starting-a-flow)
- [Showing a step and sending the input](#showing-a-step-and-sending-the-input)
- [Steps](#steps)
    - [Identify](#identify)
    - [Email and phone codes](#email-and-phone-codes)
    - [Password](#password)
    - [Passkey](#passkey)
    - [Push approval](#push-approval)
    - [Recovery codes](#recovery-codes)
    - [Signup](#signup)
- [Finishing: exchanging the code](#finishing-exchanging-the-code)
- [Reasons: when the input was not enough](#reasons-when-the-input-was-not-enough)
- [Error handling](#error-handling)
- [Security](#security)
- [Per-request options and full responses](#per-request-options-and-full-responses)

## How it works

Embedded Authorize lets your application show its own sign-in screens while Auth0 decides which steps the user has to take. It uses `POST /e/authorize` instead of a redirect to Universal Login. The SDK exposes it as `authClient.embedded`.

1. You start a flow with `embedded.authorize()`. Auth0 answers with a list of things the user can do (`next`).
2. You show one of them, collect the input, and send it with the matching method (`identify`, `verifyOtp`, `verifyPassword`, and so on). Auth0 answers with the next list.
3. When Auth0 has everything it needs, the answer is an authorization code (`status: 'code'`).
4. You exchange the code for tokens with `embedded.getTokenByCode()`.

`authClient.embedded` is **stateless**. It keeps nothing between calls. You keep two values yourself, on the server:

| Value | Where it comes from | Rule |
|-------|---------------------|------|
| `authSession` | Every step returns a new one | Always send the latest one. It is a credential. |
| `codeVerifier` | Returned once, by `authorize()` | Pass it to `getTokenByCode()` at the end. It is a credential. |

Store both on the server, in something encrypted or server-side only, and delete them when the flow ends.

## Before you start

- **Tenant:** Embedded Authorize must be turned on for your tenant. If it is not, `/e/authorize` answers `404` and the SDK throws an `EmbeddedAuthorizeError` with `error: 'feature_disabled'`.
- **Application:** a first-party application with Embedded Authorize enabled, OIDC conformant, and not set to require an organization.
- **Client authentication:** the application must be **confidential**, with a `clientSecret`. (`useMtls` is accepted: the SDK sends no secret and your `customFetch` presents the certificate. Whether `/e/authorize` accepts it on your domain is not verified, so prefer `clientSecret`.) A public client, and a client that only has a `clientAssertionSigningKey` (private key JWT), cannot start a flow with this SDK: `authorize()` throws `MissingClientAuthError` or `NotSupportedError` before it sends anything.
- **Connection:** a database connection enabled for the application, with the sign-in method your first step needs (an email or phone one-time code, or a password).
- **Steps that depend on your tenant:** signup, multi-factor steps and voice delivery are offered only when your tenant has them turned on. Pass every action your screens can show as `capabilities`. Auth0 never offers an action that is not in that list.

```ts
import { AuthClient } from '@auth0/auth0-auth-js';

const authClient = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
});
```

## Starting a flow

```ts
import { EMBEDDED_CAPABILITIES } from '@auth0/auth0-auth-js';

const step = await authClient.embedded.authorize({
  connection: 'Username-Password-Authentication',
  capabilities: EMBEDDED_CAPABILITIES, // or the subset your screens can show
  scope: 'openid profile email',
  audience: 'https://api.example.com', // optional
});

// step.status       'next'
// step.authSession  keep: send it with the next call
// step.next         what the user can do now
// step.codeVerifier keep: needed at the very end
```

`authorize()` creates the PKCE pair for you. The challenge is always `S256`, and the verifier is returned to you once. The SDK never sends the verifier anywhere except the final token request.

`scope` must contain `openid` if you want an ID token. The server does not add it for you.

`EMBEDDED_CAPABILITIES` is a frozen list of every action this SDK can send. Remove the ones your screens cannot show:

```ts
const capabilities = EMBEDDED_CAPABILITIES.filter((action) => action !== 'action:signup:v1');
```

## Showing a step and sending the input

`step.next` is a list of `NextAction` items. **Pick the screen by `action`, never by the position in the list.** Show the item you support, and check for `unknown` last.

| `action` | Show | Send with |
|----------|------|-----------|
| `action:identify:email:v1`, `…phone…`, `…username…` | A field for that identifier | `identify({ authSession, identifier, type })` |
| `action:challenge:email:v1` | A "send me a code" button for `identifier` (masked) | `challengeEmail({ authSession, index })` |
| `action:challenge:phone:v1` | The same, with `deliveryMethods` (`text`, `voice`) | `challengePhone({ authSession, index, deliveryMethod })` |
| `action:verify:otp:v1` | A code field. `channel` says where the code went | `verifyOtp({ authSession, otp, type? })` |
| `action:verify:password:v1` | A password field | `verifyPassword({ authSession, password })` |
| `action:verify:passkey:v1` | A "Sign in with a passkey" button. `authnParamsPublicKey` goes to the browser | `verifyPasskey({ authSession, credential })` |
| `action:challenge:push:v1` | A "send a push to `name`" button | `challengePush({ authSession, index })` |
| `action:verify:oob:v1` | "Waiting for approval", polling every `pollInMs` | `verifyOob({ authSession })` |
| `action:verify:recovery-code:v1` | A recovery code field | `verifyRecoveryCode({ authSession, code })` |
| `action:confirm:recovery-code:v1` | The new code `newCode`, with "I saved it" | `confirmRecoveryCode({ authSession })` |
| `action:signup:v1` | A "Sign up" choice | `signup({ authSession })` |
| `action:signup:confirm:v1` | A new password field, if `passwordComplexity` is present | `confirmSignup({ authSession, password? })` |
| `unknown` | Nothing. Fall back to a redirect login | n/a |

`index` is the `index` of the item the user picked. It selects which of the user's email addresses, phones or devices to use.

`identifier`, `name`, `newCode` and `rawAction` come from the server. Render them as text, never as markup.

**`unknown`** means the server offered something this SDK does not model, or a known action with a field this SDK could not read (then `rawAction` is a known action name). `NextAction` gets new members over time. A `switch` that ends in a `never` check stops compiling after an upgrade that adds one, so handle it: add the case or fall back to a redirect login.

`capabilities` and `next` must fit together. Auth0 offers an identify action only when you declared every action one of its sign-in methods needs, for example `identify`, `challenge` and `verify` for a code, or `identify` and `verify:password`. Declare the whole set for each method your screens support. If no action is left, the start fails with `access_denied` and `reason: 'no_next_steps'`.

Every method returns an `EmbeddedStep`:

```ts
const next = await authClient.embedded.identify({
  authSession: step.authSession,
  identifier: 'jane@example.com',
  type: 'email',
});

if (next.status === 'next') {
  // Show next.next. Send next.authSession with the following call.
  // next.reason is set when the previous input was not enough (see "Reasons").
} else {
  // next.status === 'code': the flow is finished. See "Finishing".
}
```

Each call returns a **new** `authSession`. Always send the latest one.

## Steps

### Identify

Send what the user typed, and say what it is. `type` must match an `identify` item in the current `next`.

```ts
await authClient.embedded.identify({ authSession, identifier: 'jane@example.com', type: 'email' });
await authClient.embedded.identify({ authSession, identifier: '+14155550100', type: 'phone' });
await authClient.embedded.identify({ authSession, identifier: 'jane', type: 'username' });
```

If `type` is not one of the three, `identify()` throws a `TypeError` and sends nothing.

Auth0 does not say whether the identifier belongs to a user. A wrong identifier and a wrong code look the same, on purpose. Do not try to tell them apart in your screens.

### Email and phone codes

```ts
// 1. The user picks "send me a code". `index` comes from the next item.
await authClient.embedded.challengeEmail({ authSession, index: 0 });
await authClient.embedded.challengePhone({ authSession, index: 0, deliveryMethod: 'text' }); // or 'voice'

// 2. The user types the code (digits only).
await authClient.embedded.verifyOtp({ authSession, otp: '123456' });
```

`type` on `verifyOtp` is `'oob'` by default: a code Auth0 sent by email, SMS or voice. Use `type: 'totp'` for a code from an authenticator app. Take it from `channel` of the `action:verify:otp:v1` item: `email`, `sms` and `voice` mean `'oob'`, and `totp` means `'totp'`.

A wrong code is **not** an error. You get a `next` step with a `reason` (`invalid_identifier_or_code` or `invalid_code`, see [Reasons](#reasons-when-the-input-was-not-enough)). Show the same screen with a message. After too many wrong codes the flow ends with an `EmbeddedAuthorizeError` (`access_denied`, reason `too_many_wrong_otp_attempts`).

A code can fail to arrive without any sign. Offer a "send again" button that calls `challengeEmail` or `challengePhone` again.

### Password

```ts
await authClient.embedded.verifyPassword({ authSession, password });
```

A wrong password gives `reason: 'invalid_identifier_or_password'`. Do not log or store the password.

### Passkey

A flow can start with a passkey: the first `next` has an `action:verify:passkey:v1` item next to the identify items, and the user needs no identifier. Auth0 offers it only when all of these hold:

- your `capabilities` include `action:verify:passkey:v1`;
- the connection has passkeys turned on for login;
- the request is for one of the tenant's **custom domains**: the passkey is tied to the domain it was created for (`rpId`), and Auth0 leaves the item out when there is none.

**Where the page runs.** The page that calls `navigator.credentials.get()` must be served over HTTPS from the host in `rpId` or from a subdomain of it: this is a browser rule, and a page on `app.example.com` cannot use `rpId: 'login.example.com'`. Auth0 also checks the origin that the authenticator signed. By default it accepts the custom domain and its relying party identifier, so an embedded login with a passkey belongs on a page of that domain.

The browser does the passkey step, so your server and your page share it:

```ts
// 1. On your server: send the options of the item to the page. `authSession` stays on the server.
const item = start.next.find((next) => next.action === 'action:verify:passkey:v1');
// ...respond with item.authnParamsPublicKey

// 2. In the page: decode the binary fields, ask the authenticator, and send the result as JSON.
const bytes = (base64url: string) =>
  Uint8Array.from(atob(base64url.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0));

const options = authnParamsPublicKey; // from your server
const credential = (await navigator.credentials.get({
  publicKey: {
    challenge: bytes(options.challenge),
    rpId: options.rpId,
    timeout: options.timeout,
    userVerification: options.userVerification as UserVerificationRequirement,
    allowCredentials: options.allowCredentials?.map((entry) => ({ ...entry, id: bytes(String(entry.id)) })),
  } as PublicKeyCredentialRequestOptions,
})) as PublicKeyCredential;
await fetch('/login/passkey', { method: 'POST', body: JSON.stringify(credential.toJSON()) });

// 3. On your server: send the credential with the latest `authSession`.
const step = await authClient.embedded.verifyPasskey({ authSession, credential: postedCredential }); // the JSON your page sent in step 2
```

Send the result of `credential.toJSON()`. The `PublicKeyCredential` itself cannot be sent as JSON: its binary fields are `ArrayBuffer`s. In a browser that has no `toJSON()`, encode them with the [base64url helper](./passkeys.md#exchanging-a-credential-for-tokens). `verifyPasskey()` throws a `TypeError` before it sends anything when the credential is not that JSON (a binary field is missing or is not text). It sends only the fields Auth0 accepts, because the server's schema is closed, so a field that a browser or library adds is dropped. Auth0 requires the `userHandle` of the response: a passkey that is not discoverable has none, and the step fails with `invalid_request`.

A passkey that cannot be verified is not an error: you get a `next` step with `reason: 'invalid_passkey'`, and its list has **only** a new `action:verify:passkey:v1` item with a fresh `challenge`. Use that challenge for the next try. After it there is no identify item on this `authSession`: to offer a password or a code instead, start a new flow. If the user cancels the browser prompt, nothing was sent, and the items of the first step are still valid until the `authSession` expires (15 minutes after the start).

### Push approval

```ts
await authClient.embedded.challengePush({ authSession, index: 0 });

// Then poll, `pollInMs` after each answer, from the `action:verify:oob:v1` item.
const result = await authClient.embedded.verifyOob({ authSession: latest });
// result.status === 'next' and result.reason === 'authorization_pending' means: not answered yet. Poll again.
```

Wait `pollInMs` after the previous answer arrived, `slow_down` included, and start the timer when the answer arrives: Auth0 counts the wait from the moment it answered the last poll, so a fixed-rate timer polls too early now and then, and a poll that is too early gets `slow_down` and starts the wait again. The SDK does not poll for you. Poll from your own route, one call per request, and always send the latest `authSession`.

If the user denies the push, or it times out, the flow ends with an `EmbeddedAuthorizeError` (`access_denied`, reason `authorization_rejected` or `challenge_expired`).

### Recovery codes

```ts
await authClient.embedded.verifyRecoveryCode({ authSession, code: 'ABCD-EFGH' });
```

After a recovery code is used, Auth0 issues a new one. The next step is `action:confirm:recovery-code:v1` with `newCode`. Show it on that screen and ask the user to save it, then:

```ts
await authClient.embedded.confirmRecoveryCode({ authSession });
```

Auth0 has already replaced the old recovery code when `verifyRecoveryCode()` succeeds. If the new code is lost before the user saved it (the flow is dropped, or the 15 minutes pass), the user has no valid recovery code left. Keep the `newCode` with the flow until `confirmRecoveryCode()`, and do not offer "start over" on that screen.

### Signup

Signup is a path the user **chooses**, not something Auth0 offers after a failed sign-in. The first `next` contains `action:signup:v1` only when all of these hold:

- your `capabilities` include `action:signup:confirm:v1`, and the identify, challenge and verify actions for at least one identifier the connection collects at signup;
- the connection allows signup, and the tenant has embedded signup turned on.

Its `identifiers` and `authenticationMethods.password` say what the connection collects. Show a "Sign up" choice next to your sign-in fields.

```ts
// The user chose "Sign up".
const collect = await authClient.embedded.signup({ authSession });
// collect.next now asks for the identifiers the connection collects (email, phone).
// Typically: identify() each identifier, then verifyOtp() the code Auth0 sent to it.

// When the next step is `action:signup:confirm:v1`:
await authClient.embedded.confirmSignup({ authSession: latest, password: 'a new password' });
```

Follow the `next` list at every step instead of a fixed order. Send `password` only when the `action:signup:confirm:v1` item has `passwordComplexity`, or after `reason: 'password_required'`.

If the password is not accepted, you get a `next` step with `reason: 'invalid_password'` or `'password_not_accepted'`. Show `passwordComplexity` (`minLength`, `characterTypes`) to help the user. Do not validate the password yourself: the connection's policy decides.

If Auth0 does not offer signup (the connection does not allow it, or `action:signup:v1` was not in the `next` list), `signup()` throws an `EmbeddedAuthorizeError` with `error: 'invalid_request'`.

## Finishing: exchanging the code

```ts
if (next.status === 'code') {
  const tokens = await authClient.embedded.getTokenByCode({
    code: next.code,
    codeVerifier, // from authorize()
  });

  tokens.accessToken;
  tokens.idToken;
  tokens.refreshToken; // when you asked for offline_access
  tokens.claims; // the ID token claims
}
```

- Call it **right away**. The code can be used once and expires quickly.
- It sends `code` and `code_verifier`, with the client's normal authentication. It sends no `redirect_uri`, because there is no redirect.
- The ID token's issuer, audience and expiry are validated like in the other token methods. There is no `nonce` check, because this flow sends none.
- If it fails, the flow is over. Start again with `authorize()`.

A failed exchange throws a `TokenByCodeError`, like `getTokenByCode()` on `AuthClient`.

## Reasons: when the input was not enough

A `next` step can carry a `reason`. These are not errors. Show the screen again with a message.

| `reason` | Meaning |
|----------|---------|
| `invalid_identifier_or_code` | The identifier or code was rejected (on purpose, the same for a wrong code and an unknown user) |
| `invalid_code` | A code or recovery code was wrong |
| `authorization_pending` | The push has not been approved yet. Poll again |
| `slow_down` | You polled too soon. Wait longer |
| `invalid_identifier_or_password` | The username or password was rejected |
| `invalid_passkey` | The passkey could not be verified. The `next` list has only a new passkey item, with a fresh `challenge` |
| `invalid_password`, `password_required`, `password_not_accepted` | The signup password was not accepted |
| `invalid_phone`, `too_many_requests` | A phone could not be used. `too_many_requests` here is a `next` step: show the screen again, do not retry in a loop |
| `unknown_error` | Something unexpected. Try again |

The server adds values over time. Treat a reason you do not know as a generic "try again". The `EmbeddedReason` type includes a plain `string` for that reason.

## Error handling

Everything that stops the flow is an `EmbeddedAuthorizeError`.

```ts
import { EmbeddedAuthorizeError } from '@auth0/auth0-auth-js';

try {
  await authClient.embedded.verifyOtp({ authSession, otp });
} catch (e) {
  if (e instanceof EmbeddedAuthorizeError) {
    e.error; // 'access_denied', 'invalid_request', 'invalid_grant', ...
    e.reason; // 'too_many_wrong_otp_attempts', 'challenge_expired', 'no_eligible_factors', ...
    e.statusCode;
    e.headers; // Set-Cookie removed. Read Retry-After here
    e.isRetryable; // true for 5xx, a tenant-wide 429 and network failures
    e.customErrorCode; // set when a post-login Action denied the login
    e.customErrorMessage;
  }
  throw e;
}
```

| `error` | Usual cause | What to do |
|---------|-------------|------------|
| `access_denied` | The user is blocked: too many wrong codes, a denied push, no eligible factor (`no_eligible_factors`), nothing left to offer (`no_next_steps`, usually `capabilities` that are too narrow for the connection), or a post-login Action denied the login | Stop. Show a message, or fall back to a redirect login |
| `access_denied` with status `429` | A tenant-wide rate limit: you are calling too fast | Wait for `Retry-After`, then try again. `isRetryable` is `true` |
| `invalid_grant` | The `authSession` expired (about 15 minutes after the start), is unknown, or was already used | Start again |
| `invalid_request` | The call was wrong: an action that is not in the current `next`, a bad field, a connection that is not available | Fix the call. Do not retry as it is |
| `unauthorized_client` | The application is not enabled for Embedded Authorize, or is not first-party | Fix the configuration |
| `invalid_client` | Wrong client ID or secret | Fix the configuration |
| `too_many_requests` | Attack protection blocked this user or IP. `reason` says which limit | Tell the user to wait and do not retry in a loop. `isRetryable` is `false` |
| `feature_disabled` | The tenant does not have Embedded Authorize turned on | Fix the configuration |
| `server_error` | An Auth0 server error | `isRetryable` is `true` |
| `network_error` | The request did not complete. `reason` is a short code such as `ENOTFOUND` when the runtime gives one | `isRetryable` is `true`, except for `ERR_INVALID_URL` (check `domain`). If the response was cut off, Auth0 may have processed the call: the next call can fail with `invalid_grant`, then start again |
| `invalid_response` | Auth0 answered with something the SDK cannot read | Start again. Report it if it repeats |

`reason` values are machine-readable, but Auth0 may add values and some are free text. Do not treat the list as closed.

An `AbortError` or `TimeoutError` from your own `signal` is **not** wrapped. It reaches you as it is.

The error's message, `cause` and fields never contain the `authSession`, a password, a code or the client secret. `error`, `reason`, `customErrorCode` and `customErrorMessage` are text the server sent: show them as text. The message has control characters removed and a length cap.

## Security

- **`authSession`, `codeVerifier`, the authorization code, passwords, one-time codes and recovery codes are credentials.** Keep them on the server. Never put them in a URL, a log or an error report, and never send the `authSession` or `codeVerifier` to the browser.
- **Always send the latest `authSession`.** Each call returns a new one. Auth0 can reject a session that was already used (`invalid_grant`). Never resend a step automatically after a failure: start again, or ask the user to try again.
- **One request at a time per flow.** Two calls with the same `authSession` at once race, and the loser fails. Disable the button while a call is running.
- **Protect your own step routes against CSRF.** Anyone who can make the user's browser post to your step route can push input into their flow.
- **Rate limits use your server's IP.** Auth0 sees the address of the server that calls `/e/authorize`, not the user's. IP-based limits therefore count all your users together, and one abusive user can lock out the others. Plan for `too_many_requests`, and tell your Auth0 contact if this matters to you.
- **No Auth0 session in the browser.** The login runs from your server, and nothing here passes Auth0's cookies to the browser, so the user has no single sign-on session at Auth0 after it. An application that uses a redirect login will ask them to sign in again.
- **PKCE is always on.** The SDK creates the verifier, sends an `S256` challenge, and sends the verifier only in the final token request.

## Per-request options and full responses

Every method takes `RequestOptions` as its last argument: `signal`, `headers` and `customFetch`. See [HTTP Requests and Responses](./http-requests-and-responses.md).

```ts
const controller = new AbortController();
await authClient.embedded.verifyPassword({ authSession, password }, { signal: controller.signal });
```

`getTokenByCode()` also accepts `fullResponse: true`, which returns `{ data, response }`:

```ts
const { data: tokens, response } = await authClient.embedded.getTokenByCode({
  code,
  codeVerifier,
  fullResponse: true,
});
```
