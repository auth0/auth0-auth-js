# Express Embedded Authorize Example

This example shows how to use the `@auth0/auth0-server-js` package to sign users in with **your own
screens** in an Express application, while Auth0 decides which steps each user has to take. It uses
Embedded Authorize (`POST /e/authorize`), so nobody is redirected to Universal Login.

The login page shows what Auth0 offers at each step: an email address, a phone number or a username, a one-time
code sent by email, text or voice call, a password, a passkey, a second factor (a push notification or a
recovery code), setting up a second factor (an authenticator app, a phone or push notifications, then a recovery
code), or a signup. Your server sends each input with the SDK, and the SDK keeps the login (including
Auth0's `auth_session`) in encrypted cookies until the user is signed in.

| What | Where |
|------|-------|
| The SDK setup and every route | [`src/auth0.ts`](src/auth0.ts) |
| The page that waits for a push, and the passkey step in the browser | [`public/js/poll.js`](public/js/poll.js), [`public/js/passkey.js`](public/js/passkey.js) |
| Choosing a screen from `next`, and drawing the QR codes of an enrollment | [`src/screens.ts`](src/screens.ts) |
| CSRF protection of the step routes | [`src/csrf.ts`](src/csrf.ts) |
| The login page | [`views/login.ejs`](views/login.ejs) |
| A stand-in for Auth0, so you can run it without a tenant | [`src/demo-auth0.ts`](src/demo-auth0.ts) |

## Install dependencies

The example uses the build of the packages of this repository. From the repository root:

```bash
npm install
npm run build
```

## Run it without a tenant

Leave `AUTH0_DOMAIN` empty. The example then talks to a small stand-in for Auth0 that runs inside the app
(`src/demo-auth0.ts`). It follows the shapes of the real endpoints, but it is **not Auth0** and says nothing
about what your tenant will do.

```bash
npm start
```

It listens on port 3000, or on `PORT` when you set it. Open <http://localhost:3000/login> and sign in as `jane@example.com` (the username `jane`, or the phone
`+14155550100`). The password is `Passw0rd!`. Every one-time code is `123456`, and the app logs it, as an email
or a text would deliver it. The demo has no passkeys: they need a custom domain, so try that screen against a
real tenant.

Try these:

- Sign in as `max@example.com` and finish the first step: the stand-in then asks for a second factor. Send the
  push notification, and watch the page poll: the demo "user" approves it after about 5 seconds. Or use the
  recovery code `RECOV-1234`, and save the new one the page shows. Like Auth0, the stand-in replaces the code
  as soon as it is used, so `RECOV-1234` works once per run of the app.
- Sign in as `sam@example.com` (password `Passw0rd!`): the stand-in asks to set up a second factor.
  - **Authenticator app.** Scan the QR code with an authenticator app on your phone and type the code it shows,
    or type `123456`.
  - **Phone.** Enter any number in international format (`+14155550199`) and the code `123456`. A number
    without `+` and the country code gives the "did not work" message, and the choices come back.
  - **Push notifications.** The page shows a QR code and polls. The QR code is a placeholder that no app can scan:
    the demo "app" confirms after about 5 seconds.

  Then the page asks for a recovery code, and you cannot skip that step. The stand-in forgets the setup when the
  login ends, so the next login asks again. Sign in with sam's phone, `+14155550102`, and a code instead of the
  password: phone is then not offered, because it proved the first factor.
- To see a setup that expires, choose the authenticator app and wait more than 2 minutes before you type the
  code. For push notifications, close the page as soon as the QR code shows, and open
  <http://localhost:3000/login> again 2 minutes later. Like Auth0, the stand-in drops the setup, and the page
  says so and shows the choices again.
- Choose "Create an account", use any email address, the code `123456`, and a password of 8 characters or more
  with a lowercase letter and a digit.
- Choose "Text me" or "Call me" after you enter the phone number.

- Sign in with a code, and enter a wrong code first: you get the same screen again with a message, not an
  error.
- Reload the page in the middle of a login: you get the same step again (`embedded.getNext()`). The "send the
  code again" button comes with the page that follows the send, so a reload does not bring it back.
- Open two tabs on the same step, finish the step in the first, then submit in the second: the second one is
  out of date. Auth0 answers `invalid_request`, because the action is no longer on the list, and the example
  shows `/login` with the current step. A real Auth0 tenant with replay protection turned on also answers
  `invalid_grant` when the same step is sent twice (a double click on a button): the stand-in does too.
- Look at the cookies in your browser while you are on the page of the code: the login takes three
  `__a0_embedded_tx` cookies.

## Debugging

- **Logs.** The server prints one line per step, in demo mode and against a tenant: the step, and what Auth0
  offers next or the `reason`. A failure prints the fields Auth0 sent (`error`, `reason`, `statusCode`):

  ```text
  [embedded] verifyOtp -> next {"next":["action:verify:otp:v1"],"reason":"invalid_code"}
  [embedded] authorize failed {"error":"feature_disabled","statusCode":404,"isRetryable":false}
  ```

  Nothing the user typed, no `auth_session` and no code is logged. The `[demo] one-time code ...` lines appear
  only in demo mode. Against a tenant the codes arrive by email or text.
- **Demo or tenant.** The app runs against a tenant when `AUTH0_DOMAIN` is set, also when it comes from a
  `.env` file. `AUTH0_DOMAIN= npm start` forces the demo, because a variable that is already set (even empty)
  is not replaced by the `.env` file.
- **Breakpoints.** `npm run debug` starts the app with the Node inspector on port 9229. In VS Code, run it
  from a *JavaScript Debug Terminal*, or use *Debug: Attach to Node Process*. Chrome can attach from
  `chrome://inspect`. Breakpoints work in the TypeScript files.
- **Restart on change.** `npm run dev`.

## Run it against your tenant

Rename `.env.example` to `.env` and configure your tenant:

```env
AUTH0_DOMAIN=YOUR_AUTH0_DOMAIN
AUTH0_CLIENT_ID=YOUR_AUTH0_CLIENT_ID
AUTH0_CLIENT_SECRET=YOUR_AUTH0_CLIENT_SECRET
AUTH0_SESSION_SECRET=YOUR_AUTH0_SESSION_SECRET
APP_BASE_URL=http://localhost:3000
AUTH0_CONNECTION=Username-Password-Authentication
```

`AUTH0_CONNECTION` is the name of the database connection to sign in with. `AUTH0_SESSION_SECRET` encrypts the cookies. Generate one with `openssl rand -hex 64`.

### Tenant prerequisites

- **Embedded Authorize is turned on for the tenant.** If it is not, `/e/authorize` answers `404` and the login
  stops with a message that says so.
- The application is **first-party**, **OIDC conformant** and **confidential** (it has a client secret), and has
  Embedded Authorize enabled. It must not require an organization.
- A **database connection** is enabled for the application, and `AUTH0_CONNECTION` is its name (default
  `Username-Password-Authentication`). With a wrong name, or a connection that is not enabled for the
  application, Auth0 answers `invalid_request` ("The requested connection ..."). For the
  code screens it needs email or phone one-time codes, and for the password screens a user with a password.
- What the screens can show depends on your tenant: signup needs a connection that allows it with one-time
  codes, the second-factor screens need MFA, setting up a second factor needs enrollment turned on for your
  tenant and the factors enabled in its MFA settings, voice codes need the
  tenant flag for them, and **a passkey needs a custom domain** (set `AUTH0_DOMAIN` to it) with passkeys turned
  on for the connection.
- **A passkey needs a secure page.** Serve the example over HTTPS from the custom domain or a subdomain of it:
  the browser refuses a passkey whose `rpId` does not match the page, and `http://localhost` is not the custom
  domain. For a passkey on your tenant, run the example behind a local HTTPS proxy on a host name of that domain, and set `APP_BASE_URL` to that URL.
- For the fallback to the Auth0 login page (the "Other ways to log in" link), add
  `http://localhost:3000/auth/callback` to the application's **Allowed Callback URLs**. **Log out** also goes
  through Auth0's logout when you run against a tenant, because that fallback creates an Auth0 session: add
  `http://localhost:3000` to **Allowed Logout URLs**, or Auth0 shows an error page.

## Good to know

- **`capabilities`.** Auth0 offers only the actions you list, so the example lists every action its screens can
  show, in `src/auth0.ts`. The defaults of the SDK grow with new releases, so a production application passes
  its own list. To leave enrollment out, remove the five enrollment actions (`enroll:totp`, `confirm:totp`,
  `enroll:phone`, `enroll:push` and `enroll:recovery-code`). When your tenant requires a second factor, a user
  without one then cannot finish the login (`no_eligible_factors`).
- **Cookies.** `CookieTransactionStore` keeps the login in several cookies, about 7 KB of `Cookie` header while
  a login is in progress. If a proxy in front of your application limits the header, use a server-side
  Transaction Store. See "Choosing a Transaction Store" in the `@auth0/auth0-server-js` EXAMPLES.md.
- **Your server's IP.** Auth0 sees the address of your server, not the user's, so IP-based limits count all your
  users together. Rate-limit your own routes.
- **CSRF.** Anyone who can make the user's browser post to `/login/step` can push input into their login. The
  example protects its POST routes with a CSRF token. It is the simple form (an unsigned double-submit cookie):
  see the comment in [`src/csrf.ts`](src/csrf.ts), and set Express's `trust proxy` when a proxy ends TLS in front
  of the app, so the cookies get the `Secure` flag.
- **Polling.** The page waits `pollInMs` after each answer arrives, not at a fixed rate, and calls its own
  `/login/poll` route, which calls `embedded.verifyOob()` once per request. The SDK never waits or loops.
- **Sending codes costs money.** Anonymous users reach the routes that send an email, a text or a push, and
  setting up a phone sends texts or calls to a number the user types. The example turns on both signup and
  phone setup, so anyone can create an account and then have texts or calls sent to any number. Rate-limit
  these routes, and the phone setup per number and per IP address, before you use this in production.
- **A recovery code is a credential.** The page that shows the new code is served with `Cache-Control: no-store`.
  Keep such a code out of logs and monitoring.
- **So is an enrollment QR code.** The QR code of an authenticator app holds its key, and the one of push
  notifications binds the app to the account. The example draws them on its own server with
  [`uqr`](https://github.com/unjs/uqr), so they never go to a QR image service, puts them in the page as images
  (`data:` URLs), and serves the page with `Cache-Control: no-store`. It also shows the key for typing it in by
  hand.
- **Delivery methods.** The example sends only a delivery method that the stored step offers. Auth0 refuses
  another one with `invalid_request`, and with replay protection on that uses up the step.
