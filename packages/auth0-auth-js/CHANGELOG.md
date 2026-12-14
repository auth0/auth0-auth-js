# Change Log

## [auth0-auth-js-v1.19.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.19.0) (2026-12-14)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.18.0...auth0-auth-js-v1.19.0)

**Added**
- feat(auth0-auth-js): add DPoP (RFC 9449) sender-constrained token support [\#277](https://github.com/auth0/auth0-auth-js/pull/277) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-auth-js): check max_age at the callback, validate token types and expose expiresIn [\#330](https://github.com/auth0/auth0-auth-js/pull/330) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-auth-js): accept an issuer URL as domain and add allowInsecureRequests [\#344](https://github.com/auth0/auth0-auth-js/pull/344) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-auth-js): add an optional httpTimeout client option [\#327](https://github.com/auth0/auth0-auth-js/pull/327) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-auth-js): surface mfa_token on chained MFA and the channel of an authenticator [\#276](https://github.com/auth0/auth0-auth-js/pull/276) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-auth-js): add optional state and expectedState to authorization-code flow [\#274](https://github.com/auth0/auth0-auth-js/pull/274) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-auth-js): add idTokenHint, logoutHint, state and strategy to buildLogoutUrl [\#323](https://github.com/auth0/auth0-auth-js/pull/323) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-api-js): OBO token-store seam and cache-aside path [\#290](https://github.com/auth0/auth0-auth-js/pull/290) ([tusharpandey13](https://github.com/tusharpandey13))
- feat(auth0-api-js): organizationPolicy enforcement [\#291](https://github.com/auth0/auth0-auth-js/pull/291) ([tusharpandey13](https://github.com/tusharpandey13))

**Fixed**
- fix(auth0-auth-js): keep the reason of a failed token request in the error [\#390](https://github.com/auth0/auth0-auth-js/pull/390) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-auth-js): stop checking the ID token organization on the profile token exchange [\#376](https://github.com/auth0/auth0-auth-js/pull/376) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-auth-js): stop mTLS requests when discovery has no mTLS token endpoint alias [\#357](https://github.com/auth0/auth0-auth-js/pull/357) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-auth-js): return the verified iss from verifyLogoutToken [\#363](https://github.com/auth0/auth0-auth-js/pull/363) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-auth-js): leave null authorization parameters out of the authorize request [\#339](https://github.com/auth0/auth0-auth-js/pull/339) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-auth-js): use the password-realm grant when realm is provided [\#359](https://github.com/auth0/auth0-auth-js/pull/359) ([nandan-bhat](https://github.com/nandan-bhat))

## [v1.18.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.18.0) (2026-10-21)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.17.0...auth0-auth-js-v1.18.0)

**Added**
- feat(auth0-auth-js): forward scope on the client credentials grant [\#314](https://github.com/auth0/auth0-auth-js/pull/314) ([@tusharpandey13](https://github.com/tusharpandey13))


## [v1.17.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.17.0) (2026-10-14)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.16.1...auth0-auth-js-v1.17.0)

**Added**
- feat(auth0-auth-js): add identifier verification support [\#300](https://github.com/auth0/auth0-auth-js/pull/300) ([@yogeshchoudhary147](https://github.com/yogeshchoudhary147))


## [v1.16.1](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.16.1) (2026-10-02)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.16.0...auth0-auth-js-v1.16.1)

**Breaking Changes**
- fix(auth0-auth-js): surface session expiry errors instead of silently rotating [\#295](https://github.com/auth0/auth0-auth-js/pull/295) ([@yogeshchoudhary147](https://github.com/yogeshchoudhary147))
  - `getAccessToken()` now throws `AnonymousSessionError` instead of silently creating a new session
  - `sessionReplaced` removed from the `AnonymousSession` type


## [v1.16.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.16.0) (2026-09-29)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.15.0...auth0-auth-js-v1.16.0)

**Added**
- feat(auth0-auth-js): add Session Transfer Ticket support to AnonymousSessionClient [\#283](https://github.com/auth0/auth0-auth-js/pull/283) ([@yogeshchoudhary147](https://github.com/yogeshchoudhary147))


## [v1.15.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.15.0) (2026-08-24)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.14.0...auth0-auth-js-v1.15.0)

**Added**
- feat(auth0-auth-js): add Enterprise Connect core primitives [\#256](https://github.com/auth0/auth0-auth-js/pull/256) ([@Piyush-85](https://github.com/Piyush-85))


## [v1.14.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.14.0) (2026-09-08)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.13.0...auth0-auth-js-v1.14.0)

**Added**
- feat(auth0-auth-js): add anonymous sessions support [\#269](https://github.com/auth0/auth0-auth-js/pull/269) ([@yogeshchoudhary147](https://github.com/yogeshchoudhary147))


## [v1.13.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.13.0) (2026-08-31)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.12.1...auth0-auth-js-v1.13.0)

**Added**
- feat(auth0-auth-js): add getUserInfo() to AuthClient [\#266](https://github.com/auth0/auth0-auth-js/pull/266) ([@tusharpandey13](https://github.com/tusharpandey13))
- feat(auth0-auth-js): per-request options + fullResponse envelope [\#248](https://github.com/auth0/auth0-auth-js/pull/248) ([@tusharpandey13](https://github.com/tusharpandey13))

**Fixed**
- fix(auth0-auth-js): skip setSubject when userId is falsy in test helper (jose@6 compat) [\#257](https://github.com/auth0/auth0-auth-js/pull/257) ([@Piyush-85](https://github.com/Piyush-85))


## [v1.12.1](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.12.1) (2026-08-10)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.12.0...auth0-auth-js-v1.12.1)

**Fixed**
- fix(auth0-auth-js): send client credentials on passkey register/challenge [\#239](https://github.com/auth0/auth0-auth-js/pull/239) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.12.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.12.0) (2026-07-15)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.11.0...auth0-auth-js-v1.12.0)

**Added**
- feat(auth0-auth-js): add revokeToken support [\#221](https://github.com/auth0/auth0-auth-js/pull/221) ([@jd3vi1](https://github.com/jd3vi1))


## [v1.11.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.11.0) (2026-07-03)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.10.0...auth0-auth-js-v1.11.0)

**Added**
- feat(auth0-auth-js): passwordless db connection support [\#210](https://github.com/auth0/auth0-auth-js/pull/210) ([@gyaneshgouraw-okta](https://github.com/gyaneshgouraw-okta))


## [v1.10.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.10.0) (2026-06-23)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.9.1...auth0-auth-js-v1.10.0)

**Added**
- feat(auth0-auth-js): add passwordless authentication [\#197](https://github.com/auth0/auth0-auth-js/pull/197) ([@tusharpandey13](https://github.com/tusharpandey13))
- feat(auth0-auth-js): validate organization claim in returned ID token [\#200](https://github.com/auth0/auth0-auth-js/pull/200) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.9.1](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.9.1) (2026-06-15)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.9.0...auth0-auth-js-v1.9.1)

**Fixed**
- chore(auth0-auth-js): enable stripInternal to hide @internal symbols … [\#188](https://github.com/auth0/auth0-auth-js/pull/188) ([@nandan-bhat](https://github.com/nandan-bhat))
- fix(auth0-auth-js): surface mfa_required from passkey token exchange [\#187](https://github.com/auth0/auth0-auth-js/pull/187) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.9.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.9.0) (2026-06-12)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.8.1...auth0-auth-js-v1.9.0)

**Added**
- feat(auth0-auth-js): add actor token support and act claim to Custom Token Exchange [\#175](https://github.com/auth0/auth0-auth-js/pull/175) ([@cschetan77](https://github.com/cschetan77))


## [v1.8.1](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.8.1) (2026-06-10)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.8.0...auth0-auth-js-v1.8.1)

**Fixed**
- fix(auth0-auth-js): send passkey token exchange as application/json [\#184](https://github.com/auth0/auth0-auth-js/pull/184) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.8.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.8.0) (2026-06-04)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.7.0...auth0-auth-js-v1.8.0)

**Added**
- feat(auth0-auth-js): add MFA verify support [\#179](https://github.com/auth0/auth0-auth-js/pull/179) ([@amitsingh05667](https://github.com/amitsingh05667))


## [v1.7.0](https://github.com/auth0/auth0-auth-js/tree/auth0-auth-js-v1.7.0) (2026-05-28)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.6.0...auth0-auth-js-v1.7.0)

**Added**
- feat(auth0-auth-js): add passkeys API support [\#177](https://github.com/auth0/auth0-auth-js/pull/177) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.6.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-auth-js-v1.6.0) (2026-03-24)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.5.0...auth0-auth-js-v1.6.0)

**Added**
- feat(auth0-auth-js): add support for Resource Owner Password Grant [\#92](https://github.com/auth0/auth0-auth-js/pull/92) ([frederikprijck](https://github.com/frederikprijck))

## [v1.5.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-auth-js-v1.5.0) (2026-03-06)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.4.0...auth0-auth-js-v1.5.0)

**Added**
- feat(auth0-auth-js): Add discoveryCache config option for multiple domains [\#121](https://github.com/auth0/auth0-auth-js/pull/121) ([nandan-bhat](https://github.com/nandan-bhat))
- feat(auth0-auth-js): support audience and scope in getTokenByRefreshToken [\#123](https://github.com/auth0/auth0-auth-js/pull/123) ([jacobovidal](https://github.com/jacobovidal))
- feat(auth0-auth-js): send telemetry for every request to auth0 [\#115](https://github.com/auth0/auth0-auth-js/pull/115) ([frederikprijck](https://github.com/frederikprijck))

**Fixed**
- fix(auth0-auth-js): add barcode URI and recovery codes to OOB enrollment response [\#147](https://github.com/auth0/auth0-auth-js/pull/147) ([gyaneshgouraw-okta](https://github.com/gyaneshgouraw-okta))

**Performance**
- perf(auth0-auth-js): memoize client auth creation to avoid repeated PKCS8 imports [\#135](https://github.com/auth0/auth0-auth-js/pull/135) ([nandan-bhat](https://github.com/nandan-bhat))

## [v1.4.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-auth-js-v1.4.0) (2026-01-15)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.3.0...auth0-auth-js-v1.4.0)

**Added**
- feat(auth0-auth-js): add Multi-Factor Authentication (MFA) support [\#99](https://github.com/auth0/auth0-auth-js/pull/99) ([gyaneshgouraw-okta](https://github.com/gyaneshgouraw-okta))

## [v1.3.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-auth-js-v1.3.0) (2025-12-15)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.2.0...auth0-auth-js-v1.3.0)

**Added**
- feat(auth0-auth-js): Add organization support to Custom Token Exchange [\#102](https://github.com/auth0/auth0-auth-js/pull/102) ([yogeshchoudhary147](https://github.com/yogeshchoudhary147))

## [v1.2.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-auth-js-v1.2.0) (2025-10-15)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.1.0...auth0-auth-js-v1.2.0)

**Added**
- feat(auth0-auth-js): Added exchangeToken() method with TypeScript overloads for Token Exchange Profile and Token Vault [\#75](https://github.com/auth0/auth0-auth-js/pull/75) ([btiernay](https://github.com/btiernay))
- feat(auth0-auth-js): Added ExchangeProfileOptions, TokenVaultExchangeOptions, TokenExchangeError, MissingClientAuthError [\#75](https://github.com/auth0/auth0-auth-js/pull/75) ([btiernay](https://github.com/btiernay))

**Deprecated**
- getTokenForConnection() → Use exchangeToken({ connection, ... }) [\#75](https://github.com/auth0/auth0-auth-js/pull/75) ([btiernay](https://github.com/btiernay))
- TokenForConnectionOptions → Use TokenVaultExchangeOptions [\#75](https://github.com/auth0/auth0-auth-js/pull/75) ([btiernay](https://github.com/btiernay))
- TokenForConnectionError → Use TokenExchangeError [\#75](https://github.com/auth0/auth0-auth-js/pull/75) ([btiernay](https://github.com/btiernay))

## [v1.1.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-auth-js-v1.1.0) (2025-09-16)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.0.2...auth0-auth-js-v1.1.0)

**Added**
- feat(auth0-auth-js): add support for access token subject type to Token Vault [\#43](https://github.com/auth0/auth0-auth-js/pull/43) ([guabu](https://github.com/guabu))
- feat(auth0-auth-js): make requestExpiry and authorizationDetails params explicit [\#51](https://github.com/auth0/auth0-auth-js/pull/51) ([guabu](https://github.com/guabu))
- feat(auth0-auth-js): support v2 logout endpoint for tenants that do not have an end_session_endpoint [\#48](https://github.com/auth0/auth0-auth-js/pull/48) ([frederikprijck](https://github.com/frederikprijck))
- feat(auth0-auth-js): add support for retrieving token by client credentials [\#42](https://github.com/auth0/auth0-auth-js/pull/42) ([frederikprijck](https://github.com/frederikprijck))
- feat(auth0-auth-js): expose more granular CIBA methods [\#55](https://github.com/auth0/auth0-auth-js/pull/55) ([guabu](https://github.com/guabu))
- feat(auth0-auth-js): add support for mTLS [\#52](https://github.com/auth0/auth0-auth-js/pull/52) ([frederikprijck](https://github.com/frederikprijck))
- feat(auth0-auth-js): ensure to throw an error when mTLS is being used without a custom fetch [\#61](https://github.com/auth0/auth0-auth-js/pull/61) ([frederikprijck](https://github.com/frederikprijck))

**Fixed**
- fix(auth0-auth-js): fix parameter name of requested_expiry [\#54](https://github.com/auth0/auth0-auth-js/pull/54) ([guabu](https://github.com/guabu))

## [v1.0.2](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-auth-js-v1.0.2) (2025-06-18)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.0.1...auth0-auth-js-v1.0.2)

**Fixed**
- fix: support older entry points [\#26](https://github.com/auth0/auth0-auth-js/pull/26) ([CarsonF](https://github.com/CarsonF))
- fix(auth0-auth-js): Do not document bindingMessage as optional [\#19](https://github.com/auth0/auth0-auth-js/pull/19) ([frederikprijck](https://github.com/frederikprijck))

## [v1.0.1](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-auth-js-v1.0.1) (2025-03-28)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-auth-js-v1.0.0...auth0-auth-js-v1.0.1)

This version is the same as v1.0.0 in terms of features, but we have updated the README to fix a few broken links which requires a new patch release.

## [v1.0.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-auth-js-v1.0.0) (2025-03-27)

The `@auth0/auth0-auth-js` library provides API's to interact with Auth0's Authentication Api's from withing JavaScript applications.

It contains methods to build Authorization URLs and Logout URLs, implement Backchannel Logout, verifying a logout token, and to request Tokens using the Authorization Code Flow and Refresh Tokens, as well as retrieving a Token for a Connection.

In version 1.0.0, we have added the following features:

- `AuthClient` class to interact with, that is configurable with:
  - `domain`: string
  - `clientId`: string
  - `clientSecret`: string
  - `clientAssertionSigningKey`: string | CryptoKey
  - `clientAssertionSigningAlg`: string
  - `authorizatationParams`: object
- `buildAuthorizationUrl(options)` method on `AuthClient`: Builds the URL to redirect the user-agent to to request authorization at Auth0.
  - `options.pushedAuthorizationRequests`: boolean
  - `options.authorizationParams`: object
- `buildLinkUserUrl(options)` method on `AuthClient`: Builds the URL to redirect the user-agent to to link a user to an existing account.
  - `options.connection`: string
  - `options.connectionScope`: string
  - `options.idToken`: string
  - `options.authorizationParams`: object
- `buildUnlinkUserUrl(options)` method on `AuthClient`: Builds the URL to redirect the user-agent to to unlink a user from an existing account.
  - `options.connection`: string
  - `options.idToken`: string
  - `options.authorizationParams`: object
- `backchannelAuthentication`method on `AuthClient`: Authenticates using Client-Initiated Backchannel Authentication.
- `getTokenByCode(url, options)` method on `AuthClient`: Requests a Token using the Authorization Code Flow.
  - `url`: string
  - `options.codeVerifier`: string
- `getTokenForConnection(options)` method on `AuthClient`: Requests a Token for a Connection.
  - `options.connection`: string
  - `options.loginHint`: string
  - `options.refreshToken`: string
- `getTokenByRefreshToken` method on `AuthClient`: Requests a Token using a Refresh Token.
  - `options.refreshToken`: string
- `buildLogoutUrl(options)` method on `AuthClient`: Builds the URL to redirect the user-agent to to logout from Auth0.
  - `options.returnTo`: string
- `verifyLogoutToken` method on `AuthClient`: Verifies a Logout Token.
    - `options.logoutToken`: string

