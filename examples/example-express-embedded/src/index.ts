import 'dotenv/config';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cookieParser from 'cookie-parser';
import express from 'express';
import type { Request, Response } from 'express';
import expressLayouts from 'express-ejs-layouts';
import { auth0 } from './auth0.js';
import { csrf } from './csrf.js';

// Fix to use __dirname in ES modules
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const port = process.env.PORT ? Number(process.env.PORT) : 3000;
const appBaseUrl = process.env.APP_BASE_URL ?? `http://localhost:${port}`;
const demo = !process.env.AUTH0_DOMAIN;

if (!demo && !(process.env.AUTH0_CLIENT_ID && process.env.AUTH0_CLIENT_SECRET && process.env.AUTH0_SESSION_SECRET)) {
  throw new Error('Set AUTH0_CLIENT_ID, AUTH0_CLIENT_SECRET and AUTH0_SESSION_SECRET, or leave AUTH0_DOMAIN empty for the demo.');
}

app.use(express.static(path.join(__dirname, '../public')));
app.use(expressLayouts);
app.set('layout', './layout.ejs');
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '../views'));

app.use(cookieParser());
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

app.use(
  await auth0({
    domain: process.env.AUTH0_DOMAIN ?? '',
    clientId: process.env.AUTH0_CLIENT_ID ?? 'demo-client-id',
    clientSecret: process.env.AUTH0_CLIENT_SECRET ?? 'demo-client-secret',
    appBaseUrl,
    // A demo secret that changes at every start: sessions end when the app restarts.
    sessionSecret: process.env.AUTH0_SESSION_SECRET ?? randomBytes(32).toString('hex'),
    connection: process.env.AUTH0_CONNECTION || 'Username-Password-Authentication',
  })
);

app.get('/', csrf, async (request: Request, response: Response) => {
  const user = await request.auth0Client.getUser({ request, response });

  response.render('index', { isLoggedIn: !!user, user });
});

app.listen(port, () => {
  console.log(`Example app listening on ${appBaseUrl}${demo ? ' (demo server: no tenant needed)' : ''}`);
});
