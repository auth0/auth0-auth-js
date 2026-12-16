# Change Log

## [auth0-server-js-v1.19.0-beta.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.19.0-beta.0) (2026-12-16)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.18.0...auth0-server-js-v1.19.0-beta.0)

**Added**
- feat(auth0-server-js): keep personal agent protocol (POPPY) support on top of 1.18.0. This beta includes everything in 1.18.0, and POPPY's guard now covers every login path in it, including `completePasswordlessDbConnection` [\#424](https://github.com/auth0/auth0-auth-js/pull/424) ([Piyush-85](https://github.com/Piyush-85))

**Changed**
- chore(auth0-server-js): merge main (1.18.0) into beta [\#424](https://github.com/auth0/auth0-auth-js/pull/424) ([Piyush-85](https://github.com/Piyush-85))

**Fixed**
- fix(auth0-server-js): a signed-in agent session cannot exchange its access token for a connection token (`getAccessTokenForConnection` now throws `TokenForConnectionError`) [\#424](https://github.com/auth0/auth0-auth-js/pull/424) ([Piyush-85](https://github.com/Piyush-85))

## [auth0-server-js-v1.18.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.18.0) (2026-12-14)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.17.0...auth0-server-js-v1.18.0)

**Added**
- feat(auth0-server-js): pass previousStateData to beforeSessionSaved on refresh and MFA step-up [\#414](https://github.com/auth0/auth0-auth-js/pull/414) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): add clockSkew and clockTolerance, passed to the AuthClient [\#413](https://github.com/auth0/auth0-auth-js/pull/413) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): harden requestSessionTransferToken [\#336](https://github.com/auth0/auth0-auth-js/pull/336) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): check max_age at the callback of the interactive login [\#333](https://github.com/auth0/auth0-auth-js/pull/333) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): add allowInsecureRequests and keepDomainPath [\#345](https://github.com/auth0/auth0-auth-js/pull/345) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): add challengePasswordlessDbConnection and complete PasswordlessDbConnection [\#280](https://github.com/auth0/auth0-auth-js/pull/280) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): enable MFA in resolver (multi-tenant) mode [\#279](https://github.com/auth0/auth0-auth-js/pull/279) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): add an optional httpTimeout client option [\#328](https://github.com/auth0/auth0-auth-js/pull/328) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): add getAuthClient(storeOptions) for the current request's domain [\#355](https://github.com/auth0/auth0-auth-js/pull/355) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): support Enterprise Connect with a domain resolver [\#337](https://github.com/auth0/auth0-auth-js/pull/337) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): add enableParallelTransactions option to ServerClient [\#275](https://github.com/auth0/auth0-auth-js/pull/275) ([Piyush-85](https://github.com/Piyush-85))
- feat(auth0-server-js): add optional update() to SessionStore for atomic rolling-session writes [\#281](https://github.com/auth0/auth0-auth-js/pull/281) ([Piyush-85](https://github.com/Piyush-85))

**Changed**
- chore(auth0-server-js): require @auth0/auth0-auth-js ^1.19.0 [\#419](https://github.com/auth0/auth0-auth-js/pull/419) ([Piyush-85](https://github.com/Piyush-85))

**Fixed**
- fix(auth0-server-js): keep a configured anonymous session lifetime shorter than the one Auth0 reports [\#415](https://github.com/auth0/auth0-auth-js/pull/415) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): send the ID token as id_token_hint also when it has no sid [\#412](https://github.com/auth0/auth0-auth-js/pull/412) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): store each token under the audience it was issued for and serve the latest login first [\#381](https://github.com/auth0/auth0-auth-js/pull/381) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): take the issuer for deleteByLogoutToken from the verified logout token [\#364](https://github.com/auth0/auth0-auth-js/pull/364) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): expect NotSupportedError under useMtls when discovery has no mTLS alias [\#358](https://github.com/auth0/auth0-auth-js/pull/358) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): key cached connection tokens by connection and loginHint [\#278](https://github.com/auth0/auth0-auth-js/pull/278) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): allow an invitation without an organization in startInteractiveLogin [\#361](https://github.com/auth0/auth0-auth-js/pull/361) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): match stateless cookie chunks strictly as <identifier>.<index> [\#329](https://github.com/auth0/auth0-auth-js/pull/329) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): take the session domain from the ID token iss in resolver mode [\#362](https://github.com/auth0/auth0-auth-js/pull/362) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): store the audience that the authorize request carries [\#338](https://github.com/auth0/auth0-auth-js/pull/338) ([Piyush-85](https://github.com/Piyush-85))
- fix(auth0-server-js): default the session option rolling only when it is undefined [\#326](https://github.com/auth0/auth0-auth-js/pull/326) ([Piyush-85](https://github.com/Piyush-85))

## [v1.18.0-beta.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.18.0-beta.0) (2026-11-20)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.17.0...auth0-server-js-v1.18.0-beta.0)

**Added**
- feat(auth0-server-js): add personal agent protocol (POPPY) support [\#343](https://github.com/auth0/auth0-auth-js/pull/343) ([nandan-bhat](https://github.com/nandan-bhat))

## [v1.17.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.17.0) (2026-10-23)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.16.1...auth0-server-js-v1.17.0)

**Added**
- feat(auth0-server-js): keep the passkey authSession on the server [\#312](https://github.com/auth0/auth0-auth-js/pull/312) ([nandan-bhat](https://github.com/nandan-bhat))
- feat(auth0-server-js): support identifier verification in passkey signup [\#307](https://github.com/auth0/auth0-auth-js/pull/307) ([nandan-bhat](https://github.com/nandan-bhat))

## [v1.16.1](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.16.1) (2026-10-02)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.16.0...auth0-server-js-v1.16.1)

**Fixed**
- fix(auth0-server-js): surface AnonymousSessionExpiredError on session expiry [\#294](https://github.com/auth0/auth0-auth-js/pull/294) [\#296](https://github.com/auth0/auth0-auth-js/pull/296) ([@yogeshchoudhary147](https://github.com/yogeshchoudhary147))

## [v1.16.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.16.0) (2026-10-01)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.15.0...auth0-server-js-v1.16.0)

**Added**
- feat(auth0-server-js): add anonymous sessions support [\#245](https://github.com/auth0/auth0-auth-js/pull/245) ([@cschetan77](https://github.com/cschetan77))

**Fixed**
- fix(auth0-server-js): strip @internal declarations from published types [\#286](https://github.com/auth0/auth0-auth-js/pull/286) ([@nandan-bhat](https://github.com/nandan-bhat))

**Changed**
- Bumped `@auth0/auth0-auth-js` to `^1.16.0`.

## [v1.15.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.15.0) (2026-09-22)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.14.0...auth0-server-js-v1.15.0)

**Added**
- feat(auth0-server-js): expose Experiment Center override params on AuthorizationParameters [\#270](https://github.com/auth0/auth0-auth-js/pull/270) ([@cschetan77](https://github.com/cschetan77))

## [v1.14.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.14.0) (2026-09-15)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.13.0...auth0-server-js-v1.14.0)

**Added**
- feat(auth0-server-js): add Enterprise Connect support [\#258](https://github.com/auth0/auth0-auth-js/pull/258) ([@Piyush-85](https://github.com/Piyush-85))

**Changed**
- Bumped `@auth0/auth0-auth-js` to `^1.15.0`.

## [v1.13.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.13.0) (2026-08-31)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.12.1...auth0-server-js-v1.13.0)

**Added**
- feat(auth0-server-js): expose getUserInfo delegating to auth-js [\#267](https://github.com/auth0/auth0-auth-js/pull/267) ([@tusharpandey13](https://github.com/tusharpandey13))
- feat(auth0-server-js): per-request options composed with fullResponse envelope [\#249](https://github.com/auth0/auth0-auth-js/pull/249) ([@tusharpandey13](https://github.com/tusharpandey13))

**Changed**
- Bumped `@auth0/auth0-auth-js` to `^1.13.0`.

## [v1.12.1](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.12.1) (2026-08-10)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.12.0...auth0-server-js-v1.12.1)

**Fixed**
- fix(auth0-server-js): require auth0-auth-js ^1.12.1 for passkey client auth [\#242](https://github.com/auth0/auth0-auth-js/pull/242) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.12.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.12.0) (2026-08-05)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.11.0...auth0-server-js-v1.12.0)

**Added**
- feat(auth0-server-js): send organization on the STT mint request [\#237](https://github.com/auth0/auth0-auth-js/pull/237) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.11.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.11.0) (2026-07-30)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.10.0...auth0-server-js-v1.11.0)

**Added**
- feat(auth0-server-js): add Session Transfer Token support for CTE impersonation [\#215](https://github.com/auth0/auth0-auth-js/pull/215) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.10.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.10.0) (2026-07-16)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.9.0...auth0-server-js-v1.10.0)

**Added**
- feat(auth0-server-js): add revokeRefreshToken and logout revocation support [\#222](https://github.com/auth0/auth0-auth-js/pull/222) ([@jd3vi1](https://github.com/jd3vi1))
- feat(database): add signUp and changePassword to auth-js and server-js [\#206](https://github.com/auth0/auth0-auth-js/pull/206) ([@tusharpandey13](https://github.com/tusharpandey13))


## [v1.9.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.9.0) (2026-07-02)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.8.0...auth0-server-js-v1.9.0)

**Added**
- feat(auth0-server-js): add organization support [\#211](https://github.com/auth0/auth0-auth-js/pull/211) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.8.0](https://github.com/auth0/auth0-auth-js/tree/auth0-server-js-v1.8.0) (2026-07-01)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.7.0...auth0-server-js-v1.8.0)

**Added**
- feat(auth0-server-js): enforce IPSIE session_expiry as a session ceiling [\#191](https://github.com/auth0/auth0-auth-js/pull/191) ([@nandan-bhat](https://github.com/nandan-bhat))


## [v1.7.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.7.0) (2026-06-23)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.6.1...auth0-server-js-v1.7.0)

**Added**
- feat(auth0-server-js): add passkey signup and login support [\#181](https://github.com/auth0/auth0-auth-js/pull/181) ([pmathew92](https://github.com/pmathew92))
- feat(auth0-server-js): add passwordless authentication [\#198](https://github.com/auth0/auth0-auth-js/pull/198) ([tusharpandey13](https://github.com/tusharpandey13))

## [v1.6.1](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.6.1) (2026-06-17)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.6.0...auth0-server-js-v1.6.1)

**Fixed**
- fix(auth0-server-js): export TokenExchangeError and MissingClientAuthError from public surface [\#195](https://github.com/auth0/auth0-auth-js/pull/195) ([cschetan77](https://github.com/cschetan77))

## [v1.6.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.6.0) (2026-06-16)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.5.0...auth0-server-js-v1.6.0)

**Added**
- feat(auth0-server-js): add loginWithCustomTokenExchange and customTokenExchange methods [\#176](https://github.com/auth0/auth0-auth-js/pull/176) ([cschetan77](https://github.com/cschetan77))

## [v1.5.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.5.0) (2026-06-10)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.4.0...auth0-server-js-v1.5.0)

**Added**
- feat(auth0-server-js): add multi-factor authentication (MFA) support [\#164](https://github.com/auth0/auth0-auth-js/pull/164) ([amitsingh05667](https://github.com/amitsingh05667))

## [v1.4.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.4.0) (2026-04-09)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.3.0...auth0-server-js-v1.4.0)

**Added**
- feat(auth0-server-js): Add MCD support [\#119](https://github.com/auth0/auth0-auth-js/pull/119) ([nandan-bhat](https://github.com/nandan-bhat))

## [v1.3.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.3.0) (2026-03-24)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.2.0...auth0-server-js-v1.3.0)

**Added**
- feat(auth0-server-js): support cookie secret rotation [\#131](https://github.com/auth0/auth0-auth-js/pull/131) ([frederikprijck](https://github.com/frederikprijck))
- feat(auth0-server-js): Add MRRT support in refresh token exchange [\#124](https://github.com/auth0/auth0-auth-js/pull/124) ([jacobovidal](https://github.com/jacobovidal))
- feat(auth0-server-js): send telemetry for every request to auth0 [\#116](https://github.com/auth0/auth0-auth-js/pull/116) ([frederikprijck](https://github.com/frederikprijck))

**Fixed**
- fix(auth0-server-js): ignore invalid jwe as if there is no session [\#132](https://github.com/auth0/auth0-auth-js/pull/132) ([frederikprijck](https://github.com/frederikprijck))
- fix(auth0-server-js): ensure to always include openid scope when logging in [\#133](https://github.com/auth0/auth0-auth-js/pull/133) ([frederikprijck](https://github.com/frederikprijck))
- fix(auth0-server-js): preserve existing idToken when response does not include one [\#117](https://github.com/auth0/auth0-auth-js/pull/117) ([frederikprijck](https://github.com/frederikprijck))

## [v1.2.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.2.0) (2025-12-10)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.1.0...auth0-server-js-v1.2.0)

**Added**
- feat(auth0-server-js): allow to configure path for cookie [\#94](https://github.com/auth0/auth0-auth-js/pull/94) ([frederikprijck](https://github.com/frederikprijck))

**Fixed**
- fix(auth0-server-js): correctly calculate expiresAt when updating the state [\#91](https://github.com/auth0/auth0-auth-js/pull/91) ([frederikprijck](https://github.com/frederikprijck))

## [v1.1.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.1.0) (2025-09-16)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.0.3...auth0-server-js-v1.1.0)

**Added**
- feat(auth0-server-js): expose the authClient for advanced use cases [\#58](https://github.com/auth0/auth0-auth-js/pull/58) ([guabu](https://github.com/guabu))
- feat(auth0-server-js): add support for mTLS [\#53](https://github.com/auth0/auth0-auth-js/pull/53) ([frederikprijck](https://github.com/frederikprijck))

**Fixed**
- fix(auth0-server-js): correctly compare scopes before calling auth0 [\#40](https://github.com/auth0/auth0-auth-js/pull/40) ([frederikprijck](https://github.com/frederikprijck))

## [v1.0.3](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.0.3) (2025-06-23)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.0.2...auth0-server-js-v1.0.3)

**Fixed**
- fix(auth0-server-js): StatelessStateStore cookie options [\#32](https://github.com/auth0/auth0-auth-js/pull/32) ([CarsonF](https://github.com/CarsonF))

## [v1.0.2](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.0.2) (2025-06-18)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.0.1...auth0-server-js-v1.0.2)

**Added**
- feat(auth0-server-js): Add concrete store implementations that depend on a CookieHandler [\#28](https://github.com/auth0/auth0-auth-js/pull/28) ([frederikprijck](https://github.com/frederikprijck))

**Fixed**
- fix: support older entry points [\#26](https://github.com/auth0/auth0-auth-js/pull/26) ([CarsonF](https://github.com/CarsonF))

## [v1.0.1](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.0.1) (2025-03-28)
[Full Changelog](https://github.com/auth0/auth0-auth-js/compare/auth0-server-js-v1.0.0...auth0-server-js-v1.0.1)

This version is the same as v1.0.0 in terms of features, but we have updated the README to fix a few broken links which requires a new patch release.

## [v1.0.0](https://github.com/auth0/auth0-auth-js/releases/tag/auth0-server-js-v1.0.0) (2025-03-27)

The `@auth0/auth0-server-js` library allows for implementing user authentication in web applications on a JavaScript runtime.

In version 1.0.0, we have added the following features:

- `ServerClient` class to interact with, that is configurable with:
  - `domain`: string
  - `clientId`: string
  - `clientSecret`: string
  - `clientAssertionSigningKey`: string | CryptoKey
  - `clientAssertionSigningAlg`: string
  - `authorizatationParams`: object
  - `transactionIdentifier`: string
  - `stateIdentifier`: string
  - `transactionStore`: TransactionStore
  - `stateStore`: StateStore
- `startInteractiveLogin(options, storeOptions)` method on `ServerClient`: Starts the interactive login process, and returns a URL to redirect the user-agent to to request authorization at Auth0.
  - `options.pushedAuthorizationRequests`: boolean
  - `options.appState`: object
  - `options.authorizationParams`: object
  - `storeOptions`: object
- `completeInteractiveLogin(url, storeOptions)` method on `ServerClient`:  Completes the interactive login process.
  - `url`: URL
  - `storeOptions`: object
- `startLinkUser(options, storeOptions)` method on `ServerClient`: Starts the user linking process, and returns a URL to redirect the user-agent to to request authorization at Auth0.
  - `options.connection`: string
  - `options.connectionScope`: string
  - `options.appState`: object
  - `options.authorizationParams`: object
  - `storeOptions`: object
- `completeLinkUser(url, storeOptions)` method on `ServerClient`: Completes the user linking process.
  - `url`: URL
  - `storeOptions`: object
- `startUnlinkUser(options, storeOptions)` method on `ServerClient`: Starts the user unlinking process, and returns a URL to redirect the user-agent to to initialize user unlinking at Auth0.
  - `options.connection`: string
  - `options.appState`: object
  - `options.authorizationParams`: object
  - `storeOptions`: object
- `completeUnlinkUser(url, storeOptions)` method on `ServerClient`: Completes the user unlinking process.
  - `url`: URL
  - `storeOptions`: object
- `loginBackchannel(options, storeOptions)`method on `ServerClient`: Logs in using Client-Initiated Backchannel Authentication.
  - `options.bindingMessage`: string
  - `options.loginHint.sub`: object
  - `options.authorizationParams`: object
  - `storeOptions`: object
- `getUser(storeOptions)` method on `ServerClient`: Retrieves the user from the store, or undefined if no user found.
  - `storeOptions`: object
- `getSession(storeOptions)` method on `ServerClient`: Retrieve the user session from the store, or undefined if no session found.
  - `storeOptions`: object
- `getAccessToken(storeOptions)` method on `ServerClient`: Retrieves the access token from the store, or calls Auth0 when the access token is expired and a refresh token is available in the store.
  - `storeOptions`: object
- `getAccessTokenForConnection(options, storeOptions)` method on `ServerClient`: Retrieves an access token for a connection.
  - `options.connection`: string
  - `options.loginHint`: string
  - `storeOptions`: object
- `logout(opptions, storeOptions)` method on `ServerClient`: Logs the user out and returns a URL to redirect the user-agent to after they log out.
  - `options.returnTo`: string
  - `storeOptions`: object
- `handleBackchannelLogout(logoutToken, storeOptions)` method on `ServerClient`:  Handles the backchannel logout process by verifying the logout token and deleting the session from the store if the logout token was considered valid.
  - `logoutToken`: string
  - `storeOptions`: object
