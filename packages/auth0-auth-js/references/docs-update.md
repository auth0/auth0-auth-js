# Docs Update Rules — @auth0/auth0-auth-js

## Tracked docs

| Doc | Covers | Exists |
|-----|--------|--------|
| `README.md` | Install, client setup, authorization/logout URLs, token exchange, ROPG, MFA, passkeys, DB connections, passwordless | ✅ |
| `EXAMPLES.md` | Configuration, auth URLs, tokens, logout, userinfo, passwordless, MFA, passkeys, custom token exchange, DB connections, HTTP req/resp | ✅ |
| `examples/` | Markdown usage docs linked from `EXAMPLES.md` (not runnable `.ts` apps) | ✅ |
| `skills/<feature>/SKILL.md` | Agent guidance per feature (`mfa`, `organizations`, `passkeys`, `custom-token-exchange`, `token-vault`): minimum version, the working call sequence, gotchas | ✅ |

## When you change code, update these docs

| When this changes | Update |
|-------------------|--------|
| `AuthClient` or a sub-client public method (added / removed / renamed) | `README.md` usage, `EXAMPLES.md` affected samples, the linked `examples/*.md` |
| Configuration options (`AuthClientOptions`, telemetry, client-auth options) | `README.md` configuration section |
| A new grant / flow (token exchange, passwordless, DB connection, etc.) | `README.md` + `EXAMPLES.md` (add an example) |
| Install / package name / peer requirements | `README.md` install section |
| Behaviour, API, option, default, or error of a feature that has a skill | `skills/<feature>/SKILL.md`: code sample, Gotchas, and the **Minimum version** line (the release the change ships in) |
| API of a feature that has a skill removed, renamed, or deprecated | `skills/<feature>/SKILL.md`: remove or replace every mention; a skill must never describe an API that no longer exists |

Skills: edit only the affected `skills/<feature>/SKILL.md`. Skip it when the change doesn't alter how the feature is used (refactors, internal fixes, tests). Don't edit `metadata.library_version` in a feature PR: the release sets it through `.shiprc`. A new skill must be listed in the `.shiprc` `files` with the `library_version: {MAJOR}.{MINOR}.{PATCH}` pattern, or the release won't bump it; `src/skills.spec.ts` fails when it is missing.

Update the doc **in the same PR** as the code — do not defer.
