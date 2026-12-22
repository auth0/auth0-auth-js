# Docs Update Rules — @auth0/auth0-api-js

## Tracked docs

| Doc | Covers | Exists |
|-----|--------|--------|
| `README.md` | Install, client setup, access-token verification, DPoP verification, RFC 9728 metadata, token exchange | ✅ |
| `EXAMPLES.md` | Token on behalf of a user, access token for a connection, multiple custom domains, discovery cache, DPoP authentication | ✅ |
| `skills/<feature>/SKILL.md` | Agent guidance per feature (`organizations`, `token-vault`): minimum version, the working call sequence, gotchas | ✅ |

## When you change code, update these docs

| When this changes | Update |
|-------------------|--------|
| `ApiClient` public method (added / removed / renamed) | `README.md` usage, `EXAMPLES.md` affected samples |
| Configuration options (`audience`, `domains`/resolver, `discoveryCache`, `dpop` mode) | `README.md` configuration section |
| DPoP behaviour, verification rules, or WWW-Authenticate challenges | `README.md` DPoP section, `EXAMPLES.md` DPoP examples |
| Token-exchange / delegation surface (`act` helpers, exchange profiles) | `README.md` + `EXAMPLES.md` |
| Install / package name / peer requirements | `README.md` install section |
| Behaviour, API, option, default, or error of a feature that has a skill | `skills/<feature>/SKILL.md`: code sample, Gotchas, and the **Minimum version** line (the release the change ships in) |
| API of a feature that has a skill removed, renamed, or deprecated | `skills/<feature>/SKILL.md`: remove or replace every mention; a skill must never describe an API that no longer exists |

Skills: edit only the affected `skills/<feature>/SKILL.md`. Skip it when the change doesn't alter how the feature is used (refactors, internal fixes, tests). Don't edit `metadata.library_version` in a feature PR: the release sets it through `.shiprc`. A new skill must be listed in the `.shiprc` `files` with the `library_version: {MAJOR}.{MINOR}.{PATCH}` pattern, or the release won't bump it; `src/skills.spec.ts` fails when it is missing.

Update the doc **in the same PR** as the code — do not defer.
