# Docs Update Rules — @auth0/auth0-server-js

## Tracked docs

| Doc | Covers | Exists |
|-----|--------|--------|
| `README.md` | Install, client setup, store configuration, interactive login/logout, DB connections | ✅ |
| `EXAMPLES.md` | Configuration (store/cookies/secret rotation/PrivateKeyJwt/mTLS), MCD, login/logout, backchannel, passkeys, token exchange, userinfo, session transfer, passwordless, session expiry, refresh-token revocation, backchannel logout, per-request options | ✅ |
| `MFA.md` | MFA setup, handling MFA-required, list/enroll/challenge/verify authenticators, session persistence, error handling | ✅ |
| `skills/<feature>/SKILL.md` | Agent guidance per feature (`mfa`, `organizations`, `passkeys`, `custom-token-exchange`, `token-vault`, `enterprise-connect`): minimum version, the working call sequence, gotchas | ✅ |

## When you change code, update these docs

| When this changes | Update |
|-------------------|--------|
| `ServerClient` public method (added / removed / renamed) | `README.md` usage, `EXAMPLES.md` affected samples |
| Store base classes, concrete stores, or `CookieHandler` | `README.md` store-configuration section, `EXAMPLES.md` configuration |
| Configuration options (secret/rotation, cookies, PrivateKeyJwt, mTLS, store identifier) | `README.md` + `EXAMPLES.md` configuration |
| MFA sub-client behaviour or flow | `MFA.md` |
| A new flow (backchannel, passkeys, session transfer, passwordless, session expiry) | `README.md` + `EXAMPLES.md` (add an example) |
| Install / package name / peer requirements | `README.md` install section |
| Behaviour, API, option, default, or error of a feature that has a skill | `skills/<feature>/SKILL.md`: code sample, Gotchas, and the **Minimum version** line (the release the change ships in) |
| API of a feature that has a skill removed, renamed, or deprecated | `skills/<feature>/SKILL.md`: remove or replace every mention; a skill must never describe an API that no longer exists |

Skills: edit only the affected `skills/<feature>/SKILL.md`. Skip it when the change doesn't alter how the feature is used (refactors, internal fixes, tests). Don't edit `metadata.library_version` in a feature PR: the release sets it through `.shiprc`. A new skill must be listed in `.shiprc` `files` with the `library_version: {MAJOR}.{MINOR}.{PATCH}` pattern, or the release won't bump it; `src/skills.spec.ts` fails when it is missing.

Update the doc **in the same PR** as the code — do not defer.
