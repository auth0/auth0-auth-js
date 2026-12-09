# Configuration

[← All examples](../EXAMPLES.md)

- [Configuration](#configuration)
    - [Configuring the Scopes](#configuring-the-scopes)
    - [Configuring PrivateKeyJwt](#configuring-privatekeyjwt)
    - [Configuring mTLS (Mutual TLS)](#configuring-mtls-mutual-tls)
    - [Configuring the `authorizationParams` globally](#configuring-the-authorizationparams-globally)
    - [Configuring a `customFetch` implementation](#configuring-a-customfetch-implementation)
    - [Configuring an issuer URL and local development over http](#configuring-an-issuer-url-and-local-development-over-http)
    - [Configuring a request time limit](#configuring-a-request-time-limit)
    - [Configuring discovery cache](#configuring-discovery-cache)

## Configuration

### Configuring the Scopes

By default, the SDK will request an Access Token using `'openid profile email offline_access'` as the scope. This can be changed by configuring `authorizationParams.scope`:

```ts
import { AuthClient } from '@auth0/auth0-auth-js';

const auth0 = new AuthClient({
  authorizationParams: {
    scope: 'scope_a openid profile email offline_access'
  }
});
```

In order to ensure the SDK can refresh tokens when expired, the `offline_access` scope should be included. It is also mandatory to include `openid` as part of `authorizationParams.scope`.


### Configuring PrivateKeyJwt

The SDK requires you to provide either a client secret, or private key JWT. Private Key JWT can be used by setting `clientAssertionSigningKey` when creating an instance of `AuthClient`:

```ts
import { AuthClient } from '@auth0/auth0-auth-js';
import { importPKCS8 } from 'jose';

const clientPrivateKey = `-----BEGIN PRIVATE KEY-----
....................REMOVED FOR BREVITY.........................
-----END PRIVATE KEY-----`;
const clientAssertionSigningKey = await importPKCS8(clientPrivateKey, 'RS256');
const auth0 = new AuthClient({
  clientId: '<client_id>',
  clientAssertionSigningKey,
});
```

Note that the private keys should not be committed to source control, and should be stored securely.

### Configuring mTLS (Mutual TLS)

The SDK supports mTLS (Mutual TLS) authentication, which provides stronger security by using client certificates for authentication. When using mTLS, you don't need to provide a client secret or private key JWT since the client certificate serves as the authentication mechanism.

To use mTLS, set `useMtls: true` and provide a `customFetch` implementation that includes your client certificate:

```ts
import { AuthClient } from '@auth0/auth0-auth-js';
import { Agent } from 'undici';

const auth0 = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  useMtls: true,
  customFetch: (url, options) => {
    return fetch(url, {
      ...options,
      dispatcher: new Agent({
        connect: {
          key: '...',
          cert: '...',
          ca: '...',
        },
      }),
    });
  },
});

// Example: Get a token using client credentials with mTLS
const tokenResponse = await auth0.getTokenByClientCredentials({
  audience: 'https://your-api.example.com',
});
```

**Key points for mTLS configuration:**

- **Client Certificate**: Your application must have a valid client certificate issued by a Certificate Authority (CA) that Auth0 trusts.
- **Domain Configuration**: Your Auth0 tenant must be configured to support mTLS endpoints, and its discovery document must advertise `mtls_endpoint_aliases.token_endpoint`. Without it, the SDK throws a `NotSupportedError` with the code `mtls_endpoint_aliases_missing` at the first call that needs the discovery document, and sends nothing to the token endpoint. The exception is `anonymous.mintTransferToken()`, which returns `null` instead of throwing. The anonymous session requests also go to the origin of that alias, which must use `https`.
- **No Additional Auth**: When `useMtls: true`, you don't need `clientSecret` or `clientAssertionSigningKey`. The one exception is `passkey.register()` / `passkey.challenge()`, which are not served on the mTLS endpoint aliases and accept only a `clientSecret`. See [Using Passkeys](./passkeys.md).
- **Custom Fetch Required**: You must provide a `customFetch` implementation that includes the client certificate in the TLS handshake.

> [!IMPORTANT]  
> mTLS requires proper certificate management and Auth0 tenant configuration. Make sure your Auth0 tenant supports mTLS endpoints and that your client certificates are properly configured in the Auth0 Dashboard. Learn how to configure mTLS in your Auth0 tenant by reading the [mTLS configuration documentation](https://auth0.com/docs/get-started/applications/configure-mtls).

### Configuring the `authorizationParams` globally

The `authorizationParams` object can be used to customize the authorization parameters that will be passed to the `/authorize` endpoint. This object can be passed when creating an instance of `AuthClient`, but it can also be specified when calling certain methods of the SDK, for example `buildAuthorizationUrl`. For each of these, the same rule applies in the sense that both `authorizationParams` objects will be merged, where those provided to the method, override those provided when creating the instance.

```ts
const auth0 = new AuthClient({
  authorizationParams: {
    scope: "openid profile email",
    audience: "urn:custom:api",
  },
});
```

Apart from first-class properties such as `scope`, `audience` and `redirect_uri`, `authorizationParams` also supports passing any arbitrary custom parameter to `/authorize`.

```ts
const auth0 = new AuthClient({
  authorizationParams: {
    scope: 'openid profile email',
    audience: 'urn:custom:api',
    foo: 'bar'
  },
});
```

### Configuring a `customFetch` implementation

The SDK allows to override the fetch implementation, used for making HTTP requests, by providing a custom implementation when creating an instance of `AuthClient`:

```ts
const auth0 = new AuthClient({
  customFetch: async (input, init) => {
    // Custom fetch implementation
  },
});
```

### Configuring an issuer URL and local development over http

`domain` is usually a host, such as `example.auth0.com`. It can also be an issuer URL. A URL keeps its port and its path, for an issuer that is not at the root of its host, such as an Okta custom authorization server. Discovery then uses `<issuer>/.well-known/openid-configuration`. A path is kept as given, because the issuer in the discovery document must match it exactly.

```ts
const authClient = new AuthClient({
  domain: 'https://myorg.okta.com/oauth2/default',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
});
```

The Auth0-specific endpoints, such as `/v2/logout`, MFA, passkeys and passwordless, stay at the root of the host.

For local development and tests against a mock server over `http`, set `allowInsecureRequests`. Every request to the authorization server is then allowed over `http`, including the JWKS fetch made by `verifyLogoutToken` (whose `jwks_uri` must otherwise use `https`). It is meant for local development and tests only; do not enable it in production.

```ts
const authClient = new AuthClient({
  domain: 'http://localhost:3000',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
  allowInsecureRequests: true,
});
```

`domain` is trimmed of surrounding whitespace. The constructor throws a `DomainValidationError` for a URL that uses `http` without `allowInsecureRequests` or uses another scheme, and for a host or URL that contains a query, a fragment, credentials or `/.well-known/`. Pass the issuer, such as `https://myorg.okta.com/oauth2/default`, not its metadata URL.

### Configuring a request time limit

Set `httpTimeout` to put a time limit, in milliseconds, on each HTTP request the client makes to Auth0. A request that takes longer is aborted, and the method that made it rejects the same way as when a per-request `signal` aborts it.

```ts
const auth0 = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
  httpTimeout: 10_000, // 10 seconds
});
```

How it works:
- It covers every request the client makes: discovery, the token endpoint and the other Auth0 APIs (MFA, passkeys, passwordless, database connections, anonymous sessions), and the JWKS fetch used by `verifyLogoutToken`. Requests made through the client-level `customFetch` are covered too.
- It applies to each request on its own, not to a whole method call. A method that makes more than one request (for example discovery and then the token request, or a DPoP nonce retry) gives each request the full limit.
- It works alongside a per-request `signal`: the request is aborted when either one fires.
- A per-request `customFetch` replaces the client's fetch for that call. On token endpoint requests and the other requests made through openid-client, the limit reaches it as an abort signal (`init.signal`), so it applies only if your fetch passes that signal on. Requests to the other Auth0 APIs (MFA, passkeys, passwordless, database connections) get no limit when they use a per-request `customFetch`.
- When it is not set, the SDK adds no limit. The underlying libraries keep their own limits: openid-client puts a default limit of 30 seconds on its requests (on all of them from openid-client 6.8.8, before that only on discovery), and jose puts 5 seconds on the JWKS fetch. The other requests (MFA, passkeys, passwordless, database connections and anonymous sessions) have no limit. When it is set, it replaces those limits, so it can be shorter or longer than them.
- It must be a positive integer; anything else throws a `TypeError` when the client is created.
- On runtimes without `AbortSignal.any` (Node before 18.17 or 20.3), the limit covers the time until the response headers arrive, not reading the body.

`isFederatedDomain` does not use the client, so it takes its own `httpTimeout` option. See [Enterprise Connect](./enterprise-connect.md).

For framework SDK authors: the rule and the wrapper are exported, so an SDK built on this one can validate its own `httpTimeout` setting the same way and put the same limit on requests it makes itself. Policy, such as a default or a minimum, stays in your SDK.

```ts
import { AuthClient, createTimeoutFetch, isValidHttpTimeout } from '@auth0/auth0-auth-js';

// Validate your own setting with the same rule, and raise your own error type.
if (config.httpTimeout !== undefined && !isValidHttpTimeout(config.httpTimeout)) {
  throw new MyConfigError('httpTimeout must be a positive integer (milliseconds)');
}

const client = new AuthClient({ /* ... */ httpTimeout: config.httpTimeout });

// For requests your SDK makes itself:
const limitedFetch = config.httpTimeout === undefined ? fetch : createTimeoutFetch(fetch, config.httpTimeout);
```

`createTimeoutFetch` throws a `TypeError` if the limit is not valid.

### Configuring the clock options

`openid-client` checks the `exp`, `nbf` and, when `maxAge` is set, `auth_time` claims of the ID tokens in token responses
against this server's clock, with no offset and a tolerance of 30 seconds. (The `iat` claim must be a number, but it is
not compared with the clock, so these options do not affect it.) If your server's clock differs from Auth0's, set
`clockSkew` (in seconds, positive when your clock is behind) or `clockTolerance` (in seconds) so a token that is valid is
not refused near its expiry:

```ts
const authClient = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  clientSecret: '<AUTH0_CLIENT_SECRET>',
  clockSkew: 5, // this server's clock is 5 seconds behind
  clockTolerance: 60,
});
```

Both apply to every token request of the client. When they are not set, `openid-client` keeps its own defaults.
`clockSkew` must be a finite number and `clockTolerance` a finite, non-negative number, otherwise the constructor throws a
`TypeError`.

`maxAge` is a security setting: the `auth_time` check uses the same tolerance, so a login up to `maxAge` +
`clockTolerance` seconds old is accepted. Keep the tolerance small.

### Configuring discovery cache

The SDK caches Auth0 OIDC discovery metadata in memory to avoid calling
`/.well-known/openid-configuration` on every flow.

Defaults:
- `ttl`: `600` seconds
- `maxEntries`: `100`

How it is used:
- Discovery metadata and JWKS are reused from in-memory cache across requests.
- `ttl` controls how long cached values are kept.
- `maxEntries` controls how many discovery entries are retained.

When to configure `discoveryCache`:
- [Multiple Custom Domains](https://auth0.com/docs/customize/custom-domains/multiple-custom-domains).
- High-throughput services where you want fewer metadata fetches.
- Memory-constrained environments where you want a smaller cache.

Most applications can keep the defaults. If you need different cache behavior, configure `discoveryCache`:

```ts
import { AuthClient } from '@auth0/auth0-auth-js';

const auth0 = new AuthClient({
  domain: '<AUTH0_DOMAIN>',
  clientId: '<AUTH0_CLIENT_ID>',
  discoveryCache: {
    ttl: 900,
    maxEntries: 200,
  },
});
```
To effectively disable discovery cache reuse, set `discoveryCache.ttl` to `0`.
