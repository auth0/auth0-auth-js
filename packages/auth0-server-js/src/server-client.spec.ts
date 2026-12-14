import { expect, test, afterAll, afterEach, beforeAll, beforeEach, vi, describe } from 'vitest';
import { ServerClient } from './server-client.js';
import { NotSupportedError as PublicNotSupportedError, NotSupportedErrorCode as PublicNotSupportedErrorCode } from './index.js';
import {
  InvalidConfigurationError,
  MissingRequiredArgumentError,
  MissingSessionError,
  MissingTransactionError,
  SessionExpiredError,
} from './errors.js';
import { AuthClient, TokenByCodeError, TokenResponse, TokenForConnectionError, TokenRevocationError, TokenByRefreshTokenError, TokenExchangeError, isMfaRequiredError, OrganizationValidationError, EnterpriseConnectNotSupportedError } from '@auth0/auth0-auth-js';

import * as Auth0AuthJs from '@auth0/auth0-auth-js';

import { createHash } from 'node:crypto';
import { setupServer } from 'msw/node';
import { http, HttpResponse, delay } from 'msw';
import { generateToken, jwks } from './test-utils/tokens.js';
import {
  AnonymousStore,
  AuthorizationParameters,
  LogoutOptions,
  LogoutTokenClaims,
  SessionStore,
  StateData,
  StateStore,
  TokenSet,
  TransactionStore,
} from './types.js';
import { DefaultStateStore } from './test-utils/default-state-store.js';
import { DefaultTransactionStore } from './test-utils/default-transaction-store.js';
import { DefaultAnonymousStore } from './test-utils/default-anonymous-store.js';
import { StatelessStateStore } from './store/stateless-state-store.js';
import { StatefulStateStore } from './store/stateful-state-store.js';
import type { CookieHandler } from './store/cookie-handler.js';
import { NullStateStore } from './enterprise-connect.js';
import { fingerprintRefreshToken } from './state/utils.js';

type ServerMetadata = Awaited<ReturnType<AuthClient['getServerMetadata']>>;
const asIdTokenClaims = (claims: Record<string, unknown>) =>
  claims as unknown as NonNullable<TokenResponse['claims']>;

const domain = 'auth0.local';
const fakePasskeyCredential = {
  id: 'cred_123',
  rawId: 'cred_123',
  type: 'public-key',
  response: {
    clientDataJSON: 'fake_client_data',
    authenticatorData: 'fake_authenticator_data',
    signature: 'fake_signature',
  },
};
let accessToken: string;
let mtlsAccessToken: string;
let accessTokenWithLoginHint: string;
let accessTokenWithAudienceAndBindingMessage: string;
let lastBackchannelScope: string | null;
let mockOpenIdConfiguration = {
  issuer: `https://${domain}/`,
  authorization_endpoint: `https://${domain}/authorize`,
  backchannel_authentication_endpoint: `https://${domain}/custom-authorize`,
  token_endpoint: `https://${domain}/custom/token`,
  userinfo_endpoint: `https://${domain}/userinfo`,
  end_session_endpoint: `https://${domain}/logout`,
  pushed_authorization_request_endpoint: `https://${domain}/pushed-authorize`,
  mtls_endpoint_aliases: {
    token_endpoint: `https://mtls.${domain}/oauth/token`,
    userinfo_endpoint: `https://mtls.${domain}/userinfo`,
    revocation_endpoint: `https://mtls.${domain}/oauth/revoke`,
    pushed_authorization_request_endpoint: `https://mtls.${domain}/oauth/par`,
  },
};

const restHandlers = [
  http.get(`https://${domain}/.well-known/openid-configuration`, () => {
    return HttpResponse.json(mockOpenIdConfiguration);
  }),
  http.post(mockOpenIdConfiguration.backchannel_authentication_endpoint, async ({ request }) => {
    const info = await request.formData();
    lastBackchannelScope = info.get('scope')?.toString() ?? null;

    let auth_req_id = 'auth_req_123';

    if (info.get('audience') && info.get('binding_message')) {
      auth_req_id = 'auth_req_789';
    }

    if (info.get('should_fail_token_exchange')) {
      auth_req_id = 'auth_req_should_fail';
    }

    if (info.get('authorization_details')) {
      auth_req_id = 'auth_req_with_authorization_details';
    }

    const shouldFailBCAuthorize = !!info.get('should_fail_authorize');

    return shouldFailBCAuthorize
      ? HttpResponse.json({ error: '<error_code>', error_description: '<error_description>' }, { status: 400 })
      : HttpResponse.json({
          auth_req_id: auth_req_id,
          interval: 0.5,
          expires_in: 60,
        });
  }),
  http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
    // The passkey (WebAuthn) grant sends application/json; all other grants
    // send application/x-www-form-urlencoded. Both Map and FormData expose
    // `.get()`, so the rest of the handler works against either.
    const info = (request.headers.get('content-type') ?? '').includes('application/json')
      ? new Map(Object.entries((await request.json()) as Record<string, unknown>))
      : await request.formData();

    let accessTokenToUse = accessToken;
    const scopeToReturn = info.get('scope') ?? '<scope>';

    if (info.get('auth_req_id') === 'auth_req_789') {
      accessTokenToUse = accessTokenWithAudienceAndBindingMessage;
    } else if (info.get('login_hint')) {
      accessTokenToUse = accessTokenWithLoginHint;
    }

    const shouldFailTokenExchange =
      info.get('auth_req_id') === 'auth_req_should_fail' ||
      info.get('code') === '<code_should_fail>' ||
      info.get('subject_token') === '<refresh_token_should_fail>' ||
      info.get('refresh_token') === '<refresh_token_should_fail>';

    // Session Transfer Token (STT) exchange: recognised by the session_transfer audience. Returns
    // an opaque STT (not a bearer access token) with issued_token_type set to the session-transfer
    // URN and token_type "N_A". A missing actor is rejected server-side (setActor required).
    const audienceParam = info.get('audience');
    if (typeof audienceParam === 'string' && audienceParam.endsWith(':session_transfer')) {
      if (!info.get('actor_token')) {
        return HttpResponse.json(
          {
            error: 'invalid_request',
            error_description: 'setActor is required when requesting a session transfer token via token exchange.',
          },
          { status: 400 }
        );
      }
      return HttpResponse.json({
        access_token: '<opaque-session-transfer-token>',
        issued_token_type: 'urn:auth0:params:oauth:token-type:session_transfer_token',
        token_type: 'N_A',
        expires_in: 60,
        scope: scopeToReturn,
      });
    }

    return shouldFailTokenExchange
      ? HttpResponse.json({ error: '<error_code>', error_description: '<error_description>' }, { status: 400 })
      : HttpResponse.json({
          access_token: accessTokenToUse,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 60,
          token_type: 'Bearer',
          scope: scopeToReturn,
          ...(info.get('auth_req_id') === 'auth_req_with_authorization_details'
            ? { authorization_details: [{ type: 'accepted' }] }
            : {}),
        });
  }),

  http.post(`https://${domain}/passkey/register`, async () => {
    return HttpResponse.json({
      auth_session: 'auth_session_register_123',
      authn_params_public_key: {
        challenge: 'register_challenge',
        rp: { id: domain, name: 'Test RP' },
        user: { id: 'user_handle_123', name: 'jane@example.com', displayName: 'Jane' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
  }),

  http.post(`https://${domain}/passkey/challenge`, async () => {
    return HttpResponse.json({
      auth_session: 'auth_session_challenge_123',
      authn_params_public_key: {
        challenge: 'login_challenge',
        rpId: domain,
      },
    });
  }),

  http.post(mockOpenIdConfiguration.mtls_endpoint_aliases.token_endpoint, async () => {
    return HttpResponse.json({
      access_token: mtlsAccessToken,
      id_token: await generateToken(domain, 'user_123', '<client_id>'),
      expires_in: 60,
      token_type: 'Bearer',
      scope: '<scope>',
    });
  }),

  http.post(mockOpenIdConfiguration.pushed_authorization_request_endpoint, () => {
    return HttpResponse.json(
      {
        request_uri: 'request_uri_123',
        expires_in: 60,
      },
      { status: 201 }
    );
  }),

  http.get(`https://${domain}/userinfo`, ({ request }) => {
    const authHeader = request.headers.get('authorization');

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return HttpResponse.json(
        { error: 'unauthorized', error_description: 'Missing or invalid authorization header' },
        { status: 401 }
      );
    }

    const token = authHeader.replace('Bearer ', '');

    if (token === '<userinfo_401>') {
      return HttpResponse.json(
        { error: 'unauthorized', error_description: 'The access token expired' },
        { status: 401 }
      );
    }

    return HttpResponse.json({
      sub: 'user_123',
      name: 'Jane Doe',
      email: 'jane@example.com',
      email_verified: true,
    });
  }),
];

const server = setupServer(...restHandlers);

// Start server before all tests
beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));

// Close server after all tests
afterAll(() => server.close());

beforeEach(async () => {
  accessToken = await generateToken(domain, 'user_123');
  accessTokenWithLoginHint = await generateToken(domain, 'user_456');
  accessTokenWithAudienceAndBindingMessage = await generateToken(domain, 'user_789');
  mtlsAccessToken = await generateToken(domain, 'mtls_user_123');
  lastBackchannelScope = null;
});

afterEach(() => {
  mockOpenIdConfiguration = {
    issuer: `https://${domain}/`,
    authorization_endpoint: `https://${domain}/authorize`,
    backchannel_authentication_endpoint: `https://${domain}/custom-authorize`,
    token_endpoint: `https://${domain}/custom/token`,
    userinfo_endpoint: `https://${domain}/userinfo`,
    end_session_endpoint: `https://${domain}/logout`,
    pushed_authorization_request_endpoint: `https://${domain}/pushed-authorize`,
    mtls_endpoint_aliases: {
      token_endpoint: `https://mtls.${domain}/oauth/token`,
      userinfo_endpoint: `https://mtls.${domain}/userinfo`,
      revocation_endpoint: `https://mtls.${domain}/oauth/revoke`,
      pushed_authorization_request_endpoint: `https://mtls.${domain}/oauth/par`,
    },
  };
  server.resetHandlers();
});

test('should create an instance', () => {
  const serverClient = new ServerClient({
    domain: 'auth0.local',
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  expect(serverClient).toBeDefined();
});

test('should normalize static domain when provided as a URL', async () => {
  const serverClient = new ServerClient({
    domain: 'https://AUTH0.LOCAL/some/path',
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const url = await serverClient.startInteractiveLogin();
  expect(url.host).toBe(domain);
});

test('should not create an instance when no stateStore provided', () => {
  expect(
    () =>
      new ServerClient({
        domain: '',
        clientId: '',
        clientSecret: '',
        transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
        //eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any)
  ).toThrowError(`The argument 'stateStore' is required but was not provided.`);
});

test('should not create an instance when no transactionStore provided', () => {
  expect(
    () =>
      new ServerClient({
        domain: '',
        clientId: '',
        clientSecret: '',
        stateStore: new DefaultStateStore({ secret: '<secret>' }),
        //eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any)
  ).toThrowError(`The argument 'transactionStore' is required but was not provided.`);
});

test('should not create an instance when domain is not string or function', () => {
  const createClient = () =>
    new ServerClient({
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      domain: 123 as any,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    });

  expect(createClient).toThrowError(InvalidConfigurationError);
  expect(createClient).toThrowError('domain must be a string or resolver function');
});

test('authClient - should throw when using a resolver', () => {
  const serverClient = new ServerClient({
    domain: async () => domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  expect(() => serverClient.authClient).toThrowError(InvalidConfigurationError);
});

describe('getAuthClient', () => {
  const stores = () => ({
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  test('returns the same client as authClient in static mode', async () => {
    const serverClient = new ServerClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>', ...stores() });

    expect(await serverClient.getAuthClient()).toBe(serverClient.authClient);
  });

  test('resolves the domain from storeOptions on each call in resolver mode', async () => {
    const discovered: string[] = [];
    const customFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(input instanceof Request ? input.url : input);
      discovered.push(url.host);
      return Response.json({ issuer: `https://${url.host}/`, token_endpoint: `https://${url.host}/oauth/token` });
    });
    const resolver = vi.fn(async (context?: { host: string }) => context!.host);
    const serverClient = new ServerClient<{ host: string }>({
      domain: resolver,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      customFetch,
      ...stores(),
    });

    const brand1 = await serverClient.getAuthClient({ host: 'brand-1.example.com' });
    const brand2 = await serverClient.getAuthClient({ host: 'brand-2.example.com' });

    expect(resolver.mock.calls).toEqual([[{ host: 'brand-1.example.com' }], [{ host: 'brand-2.example.com' }]]);
    expect(brand1).not.toBe(brand2);
    expect((await brand1.getServerMetadata()).issuer).toBe('https://brand-1.example.com/');
    expect((await brand2.getServerMetadata()).issuer).toBe('https://brand-2.example.com/');
    expect(discovered).toEqual(['brand-1.example.com', 'brand-2.example.com']);
  });

  test('throws the error of a failing resolver', async () => {
    const serverClient = new ServerClient({
      domain: async () => {
        throw new Error('<resolver_failed>');
      },
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      ...stores(),
    });

    await expect(serverClient.getAuthClient()).rejects.toThrowError('<resolver_failed>');
  });

  test('throws InvalidConfigurationError when the resolver returns no domain', async () => {
    const serverClient = new ServerClient({ domain: async () => '', clientId: '<client_id>', clientSecret: '<client_secret>', ...stores() });

    await expect(serverClient.getAuthClient()).rejects.toThrowError(InvalidConfigurationError);
  });

  test('is not blocked with enterpriseConnect, and returns the same client as authClient', async () => {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enterpriseConnect: true,
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    });

    expect(await serverClient.getAuthClient()).toBe(serverClient.authClient);
  });
});

test('configuration - should use mTLS when useMtls is true', async () => {
  const mockTransactionStore = {
    get: vi.fn().mockResolvedValue({
      codeVerifier: 'test-code-verifier',
    }),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    useMtls: true,
    // For mTLS to actually work in an actual application,
    // a custom fetch implementation should be provided, containing the corresponding configuration for mTLS.
    customFetch: fetch,
    stateStore: mockStateStore,
    transactionStore: mockTransactionStore,
  });

  await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

  // Verify that the mTLS token endpoint was called (indirectly through the auth client)
  expect(mockStateStore.set).toHaveBeenCalled();
  const stateData = mockStateStore.set.mock.calls[0]?.[1];

  // The access token should be the mTLS token since useMtls is true
  expect(stateData).toBeDefined();
  expect(stateData.tokenSets[0].accessToken).toBe(mtlsAccessToken);
});

test('configuration - should throw when useMtls is true but no aliasses, and save no session', async () => {
  // @ts-expect-error Ignore the fact that this property is not defined as optional in the test.
  delete mockOpenIdConfiguration.mtls_endpoint_aliases;

  const mockTransactionStore = {
    get: vi.fn().mockResolvedValue({
      codeVerifier: 'test-code-verifier',
    }),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    discoveryCache: { ttl: 11, maxEntries: 3 },
    useMtls: true,
    // For mTLS to actually work in an actual application,
    // a custom fetch implementation should be provided, containing the corresponding configuration for mTLS.
    customFetch: fetch,
    stateStore: mockStateStore,
    transactionStore: mockTransactionStore,
  });

  // Without an alias, the code exchange would silently go to the plain oauth/token endpoint.
  await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).rejects.toMatchObject({
    name: 'NotSupportedError',
    code: 'mtls_endpoint_aliases_missing',
  });
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('startInteractiveLogin - should throw when redirect_uri not provided', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  await expect(serverClient.startInteractiveLogin()).rejects.toThrowError(
    "The argument 'authorizationParams.redirect_uri' is required but was not provided."
  );
});

test('startInteractiveLogin - should call domain resolver with storeOptions', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const storeOptions = { request: { headers: { host: 'example.test' } } };

  await serverClient.startInteractiveLogin(
    {
      authorizationParams: {
        redirect_uri: '/test_redirect_uri',
      },
    },
    storeOptions
  );

  expect(domainResolver).toHaveBeenCalledWith(storeOptions);
});

test('startInteractiveLogin - should throw when resolver returns no domain', async () => {
  const domainResolver = vi.fn().mockResolvedValue(null);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  await expect(
    serverClient.startInteractiveLogin({
      authorizationParams: {
        redirect_uri: '/test_redirect_uri',
      },
    })
  ).rejects.toThrowError('domainResolver returned no domain');
});

test('startInteractiveLogin - should throw when resolver returns a non-string domain', async () => {
  const domainResolver = vi.fn().mockResolvedValue(123 as unknown as string);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  await expect(
    serverClient.startInteractiveLogin({
      authorizationParams: {
        redirect_uri: '/test_redirect_uri',
      },
    })
  ).rejects.toThrowError('domainResolver returned no domain');
});

test('startInteractiveLogin - should include openid scope when using a resolver', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const url = await serverClient.startInteractiveLogin({
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: 'profile',
    },
  });

  expect(url.searchParams.get('scope')).toBe('openid profile');
});

test('startInteractiveLogin - should include openid scope for static domain', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: 'profile',
    },
  });

  const url = await serverClient.startInteractiveLogin();

  expect(url.searchParams.get('scope')).toBe('openid profile');
});

test('startInteractiveLogin - should build the authorization url', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const url = await serverClient.startInteractiveLogin();

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/authorize');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  expect(url.searchParams.get('scope')).toBe('openid profile email offline_access');
  expect(url.searchParams.get('response_type')).toBe('code');
  expect(url.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(url.searchParams.get('code_challenge_method')).toBe('S256');
  expect(url.searchParams.size).toBe(6);
});

test('startInteractiveLogin - should build the authorization url for PAR', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const url = await serverClient.startInteractiveLogin({ pushedAuthorizationRequests: true });

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/authorize');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('request_uri')).toBe('request_uri_123');
  expect(url.searchParams.size).toBe(2);
});

test('startInteractiveLogin - should throw when using PAR without PAR support', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    discoveryCache: { ttl: 12, maxEntries: 4 },
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });


  // @ts-expect-error Ignore the fact that this property is not defined as optional in the test.
  delete mockOpenIdConfiguration.pushed_authorization_request_endpoint;

  await expect(serverClient.startInteractiveLogin({ pushedAuthorizationRequests: true })).rejects.toThrowError(
    'The Auth0 tenant does not have pushed authorization requests enabled. Learn how to enable it here: https://auth0.com/docs/get-started/applications/configure-par'
  );
});

test('startInteractiveLogin - should build the authorization url with audience when provided', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      audience: '<audience>',
      redirect_uri: '/test_redirect_uri',
    },
  });

  const url = await serverClient.startInteractiveLogin();

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/authorize');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  expect(url.searchParams.get('scope')).toBe('openid profile email offline_access');
  expect(url.searchParams.get('response_type')).toBe('code');
  expect(url.searchParams.get('audience')).toBe('<audience>');
  expect(url.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(url.searchParams.get('code_challenge_method')).toBe('S256');
  expect(url.searchParams.size).toBe(7);
});

test('startInteractiveLogin - should build the authorization url with scope when provided', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: '<scope>',
    },
  });

  const url = await serverClient.startInteractiveLogin();

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/authorize');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  expect(url.searchParams.get('response_type')).toBe('code');
  expect(url.searchParams.get('scope')).toBe('openid <scope>');
  expect(url.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(url.searchParams.get('code_challenge_method')).toBe('S256');
  expect(url.searchParams.size).toBe(6);
});

test('startInteractiveLogin - should always include openid in scope even when custom scope provided', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: 'read:data write:data',
    },
  });

  const url = await serverClient.startInteractiveLogin();

  const scope = url.searchParams.get('scope');
  expect(scope).toContain('openid');
  expect(scope).toContain('read:data');
  expect(scope).toContain('write:data');
  expect(scope).toBe('openid read:data write:data');
});

test('startInteractiveLogin - should not duplicate openid when already present in custom scope', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: 'openid read:data',
    },
  });

  const url = await serverClient.startInteractiveLogin();

  const scope = url.searchParams.get('scope');
  expect(scope).toBe('openid read:data');
  // Verify openid appears only once
  expect(scope?.split(' ').filter((s) => s === 'openid').length).toBe(1);
});

test('startInteractiveLogin - should build the authorization url with custom parameter when provided', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: '<scope>',
      foo: '<bar>',
    },
  });

  const url = await serverClient.startInteractiveLogin();

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/authorize');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  expect(url.searchParams.get('response_type')).toBe('code');
  expect(url.searchParams.get('foo')).toBe('<bar>');
  expect(url.searchParams.get('scope')).toBe('openid <scope>');
  expect(url.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(url.searchParams.get('code_challenge_method')).toBe('S256');
  expect(url.searchParams.size).toBe(7);
});

test('startInteractiveLogin - should include experiment override params on the authorization url', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: '<scope>',
    },
  });

  const url = await serverClient.startInteractiveLogin({
    authorizationParams: {
      experiment_id: '<experiment_id>',
      variation_id: '<variation_id>',
      segment_id: '<segment_id>',
    },
  });

  expect(url.searchParams.get('experiment_id')).toBe('<experiment_id>');
  expect(url.searchParams.get('variation_id')).toBe('<variation_id>');
  expect(url.searchParams.get('segment_id')).toBe('<segment_id>');
});

test('startInteractiveLogin - should include experiment override params without segment_id on the authorization url', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: '<scope>',
    },
  });

  const url = await serverClient.startInteractiveLogin({
    authorizationParams: {
      experiment_id: '<experiment_id>',
      variation_id: '<variation_id>',
    },
  });

  expect(url.searchParams.get('experiment_id')).toBe('<experiment_id>');
  expect(url.searchParams.get('variation_id')).toBe('<variation_id>');
  expect(url.searchParams.has('segment_id')).toBe(false);
});

test('startInteractiveLogin - should build the authorization url and override global authorizationParams', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: '<scope>',
      foo: '<bar>',
    },
  });

  const url = await serverClient.startInteractiveLogin({
    authorizationParams: {
      redirect_uri: '/test_redirect_uri2',
      scope: '<scope2>',
      foo: '<bar2>',
    },
  });

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/authorize');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('redirect_uri')).toBe('/test_redirect_uri2');
  expect(url.searchParams.get('response_type')).toBe('code');
  expect(url.searchParams.get('foo')).toBe('<bar2>');
  expect(url.searchParams.get('scope')).toBe('openid <scope2>');
  expect(url.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(url.searchParams.get('code_challenge_method')).toBe('S256');
  expect(url.searchParams.size).toBe(7);
});

test('startInteractiveLogin - should put appState in transaction store', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: '<scope>',
      foo: '<bar>',
    },
    transactionStore: mockTransactionStore,
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await serverClient.startInteractiveLogin({
    appState: {
      returnTo: 'foo',
    },
  });
  expect(mockTransactionStore.set).toHaveBeenCalledWith(
    '__a0_tx',
    expect.objectContaining({
      appState: {
        returnTo: 'foo',
      },
    }),
    false,
    undefined
  );
});

test('startInteractiveLogin - should store domain in transaction', async () => {
  const domainResolver = vi.fn().mockResolvedValue('https://AUTH0.LOCAL');
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: 'openid profile',
    },
    transactionStore: mockTransactionStore,
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
  });

  await serverClient.startInteractiveLogin();

  expect(mockTransactionStore.set).toHaveBeenCalledWith(
    '__a0_tx',
    expect.objectContaining({
      domain,
    }),
    false,
    undefined
  );
});

test('startLinkUser - should throw when no idToken in the store', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.startLinkUser({
      connection: '<connection>',
      connectionScope: '<connection_scope>',
    })
  ).rejects.toThrowError(
    'Unable to start the user linking process without a logged in user. Ensure to login using the SDK before starting the user linking process.'
  );
});

test('startLinkUser - should throw when session domain does not match current domain', async () => {
  const domainResolver = vi.fn().mockResolvedValue('other.local');
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  await expect(
    serverClient.startLinkUser({ connection: '<connection>', connectionScope: '<connection_scope>' })
  ).rejects.toThrowError(MissingSessionError);
});

test('startLinkUser - should build the link user url', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    transactionStore: {
      get: vi.fn().mockResolvedValue({}),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
  });

  const linkUserUrl = await serverClient.startLinkUser({
    connection: '<connection>',
    connectionScope: '<connection_scope>',
  });

  expect(linkUserUrl.host).toBe(domain);
  expect(linkUserUrl.pathname).toBe('/authorize');
  expect(linkUserUrl.searchParams.get('client_id')).toBe('<client_id>');
  expect(linkUserUrl.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  expect(linkUserUrl.searchParams.get('scope')).toBe('openid link_account offline_access');
  expect(linkUserUrl.searchParams.get('response_type')).toBe('code');
  expect(linkUserUrl.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(linkUserUrl.searchParams.get('code_challenge_method')).toBe('S256');
  expect(linkUserUrl.searchParams.get('id_token_hint')).toBe('<id_token>');
  expect(linkUserUrl.searchParams.get('requested_connection')).toBe('<connection>');
  expect(linkUserUrl.searchParams.get('requested_connection_scope')).toBe('<connection_scope>');
  expect(linkUserUrl.searchParams.size).toBe(9);
});

test('startLinkUser - should build the link user url in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    domain,
  });

  const linkUrl = new URL(`https://${domain}/authorize?client_id=<client_id>`);
  linkUrl.searchParams.set('requested_connection', '<connection>');
  linkUrl.searchParams.set('requested_connection_scope', '<connection_scope>');
  const linkSpy = vi
    .spyOn(AuthClient.prototype, 'buildLinkUserUrl')
    .mockResolvedValue({ linkUserUrl: linkUrl, codeVerifier: '<code_verifier>' });
  const metadataSpy = vi
    .spyOn(AuthClient.prototype, 'getServerMetadata')
    .mockResolvedValue({ issuer: `https://${domain}/` } as ServerMetadata);

  let linkUserUrl: URL;
  try {
    linkUserUrl = await serverClient.startLinkUser({
      connection: '<connection>',
      connectionScope: '<connection_scope>',
    });
  } finally {
    linkSpy.mockRestore();
    metadataSpy.mockRestore();
  }

  expect(linkUserUrl.host).toBe(domain);
  expect(linkUserUrl.pathname).toBe('/authorize');
  expect(linkUserUrl.searchParams.get('requested_connection')).toBe('<connection>');
  expect(mockTransactionStore.set).toHaveBeenCalled();
});

test('startLinkUser - should put appState in transaction store', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: '<scope>',
      foo: '<bar>',
    },
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
  });

  await serverClient.startLinkUser({
    connection: '<connection>',
    connectionScope: '<connection_scope>',
    appState: {
      returnTo: 'foo',
    },
  });
  expect(mockTransactionStore.set).toHaveBeenCalledWith(
    '__a0_tx',
    expect.objectContaining({
      appState: {
        returnTo: 'foo',
      },
    }),
    false,
    undefined
  );
});

test('startLinkUser - should use audience from options when provided', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      audience: '<default_audience>',
    },
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
  });

  await serverClient.startLinkUser({
    connection: '<connection>',
    connectionScope: '<connection_scope>',
    authorizationParams: {
      audience: '<override_audience>',
    },
  });

  const args = mockTransactionStore.set.mock.calls[0];
  expect(args?.[1]).toMatchObject({ audience: '<override_audience>' });
});

test('startUnlinkUser - should throw when no idToken in the store', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.startUnlinkUser({
      connection: '<connection>',
    })
  ).rejects.toThrowError(
    'Unable to start the user unlinking process without a logged in user. Ensure to login using the SDK before starting the user unlinking process.'
  );
});

test('startUnlinkUser - should throw when session domain does not match current domain', async () => {
  const domainResolver = vi.fn().mockResolvedValue('other.local');
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.startUnlinkUser({ connection: '<connection>' })).rejects.toThrowError(MissingSessionError);
});

test('startUnlinkUser - should build the unlink user url', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    transactionStore: {
      get: vi.fn().mockResolvedValue({}),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
  });

  const linkUserUrl = await serverClient.startUnlinkUser({
    connection: '<connection>',
  });

  expect(linkUserUrl.host).toBe(domain);
  expect(linkUserUrl.pathname).toBe('/authorize');
  expect(linkUserUrl.searchParams.get('client_id')).toBe('<client_id>');
  expect(linkUserUrl.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  expect(linkUserUrl.searchParams.get('scope')).toBe('openid unlink_account');
  expect(linkUserUrl.searchParams.get('response_type')).toBe('code');
  expect(linkUserUrl.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(linkUserUrl.searchParams.get('code_challenge_method')).toBe('S256');
  expect(linkUserUrl.searchParams.get('id_token_hint')).toBe('<id_token>');
  expect(linkUserUrl.searchParams.get('requested_connection')).toBe('<connection>');
  expect(linkUserUrl.searchParams.size).toBe(8);
});

test('startUnlinkUser - should build the unlink user url in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    domain,
  });

  const unlinkUrl = new URL(`https://${domain}/authorize?client_id=<client_id>`);
  unlinkUrl.searchParams.set('requested_connection', '<connection>');
  const unlinkSpy = vi
    .spyOn(AuthClient.prototype, 'buildUnlinkUserUrl')
    .mockResolvedValue({ unlinkUserUrl: unlinkUrl, codeVerifier: '<code_verifier>' });
  const metadataSpy = vi
    .spyOn(AuthClient.prototype, 'getServerMetadata')
    .mockResolvedValue({ issuer: `https://${domain}/` } as ServerMetadata);

  let unlinkUserUrl: URL;
  try {
    unlinkUserUrl = await serverClient.startUnlinkUser({
      connection: '<connection>',
    });
  } finally {
    unlinkSpy.mockRestore();
    metadataSpy.mockRestore();
  }

  expect(unlinkUserUrl.host).toBe(domain);
  expect(unlinkUserUrl.pathname).toBe('/authorize');
  expect(unlinkUserUrl.searchParams.get('requested_connection')).toBe('<connection>');
  expect(mockTransactionStore.set).toHaveBeenCalled();
});

test('startUnlinkUser - should put appState in transaction store', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      scope: '<scope>',
      foo: '<bar>',
    },
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
  });

  await serverClient.startUnlinkUser({
    connection: '<connection>',
    appState: {
      returnTo: 'foo',
    },
  });
  expect(mockTransactionStore.set).toHaveBeenCalledWith(
    '__a0_tx',
    expect.objectContaining({
      appState: {
        returnTo: 'foo',
      },
    }),
    false,
    undefined
  );
});

test('startUnlinkUser - should use audience from options when provided', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      audience: '<default_audience>',
    },
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
  });

  await serverClient.startUnlinkUser({
    connection: '<connection>',
    authorizationParams: {
      audience: '<override_audience>',
    },
  });

  const args = mockTransactionStore.set.mock.calls[0];
  expect(args?.[1]).toMatchObject({ audience: '<override_audience>' });
});

describe('the transaction stores the audience of the authorize request', () => {
  type Start = (serverClient: ServerClient, authorizationParams?: AuthorizationParameters) => Promise<URL>;

  const setup = (clientAudience?: string) => {
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const stateStore = {
      get: vi.fn().mockResolvedValue({ user: { sub: '<sub>' }, idToken: '<id_token>' }),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      authorizationParams: {
        redirect_uri: '/test_redirect_uri',
        ...(clientAudience ? { audience: clientAudience } : {}),
      },
      transactionStore,
      stateStore,
    });
    return { serverClient, storedAudience: () => transactionStore.set.mock.calls[0]![1].audience };
  };

  describe.each<[string, Start]>([
    [
      'startInteractiveLogin',
      (serverClient, authorizationParams) =>
        serverClient.startInteractiveLogin(authorizationParams ? { authorizationParams } : undefined),
    ],
    [
      'startLinkUser',
      (serverClient, authorizationParams) =>
        serverClient.startLinkUser({
          connection: '<connection>',
          connectionScope: '<connection_scope>',
          authorizationParams,
        }),
    ],
    [
      'startUnlinkUser',
      (serverClient, authorizationParams) =>
        serverClient.startUnlinkUser({ connection: '<connection>', authorizationParams }),
    ],
  ])('%s', (_, start) => {
    test.each<[string, string | undefined, AuthorizationParameters | undefined, string | undefined]>([
      ['no audience in the call', '<client_audience>', undefined, '<client_audience>'],
      ['an audience in the call', '<client_audience>', { audience: '<call_audience>' }, '<call_audience>'],
      ['audience: undefined in the call', '<client_audience>', { audience: undefined }, undefined],
      ['no audience in the client or the call', undefined, {}, undefined],
      ['call params with other keys but no audience', '<client_audience>', { scope: '<scope>' }, '<client_audience>'],
      // The request only carries own keys, so an inherited `audience` does not remove the client's.
      [
        'an inherited audience key in the call',
        '<client_audience>',
        Object.create({ audience: undefined }) as AuthorizationParameters,
        '<client_audience>',
      ],
    ])('%s', async (_, clientAudience, callParams, expected) => {
      const { serverClient, storedAudience } = setup(clientAudience);

      const url = await start(serverClient, callParams);

      expect(url.searchParams.get('audience') ?? undefined).toBe(expected);
      expect(storedAudience()).toBe(expected);
    });

    test('audience: null in the call stores no audience and sends none', async () => {
      const { serverClient, storedAudience } = setup('<client_audience>');

      // `audience` is typed as a string; a JavaScript caller can still pass null.
      const url = await start(serverClient, { audience: null } as unknown as AuthorizationParameters);

      // Not the text "null", and not the client's audience either.
      expect(url.searchParams.has('audience')).toBe(false);
      expect(storedAudience()).toBeUndefined();
    });
  });
});

test('completeInteractiveLogin - should throw when no transaction', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  await expect(
    serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123&state=abc`))
  ).rejects.toThrowError('The transaction is missing.');
});

test('completeInteractiveLogin - should throw an error when token exchange failed', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn().mockResolvedValue({}),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=<code_should_fail>`))
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_code_error',
      message: 'There was an error while trying to request a token.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('completeInteractiveLogin - should fail when id_token iss is missing in resolver mode (handled by underlying SDK)', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  await serverClient.startInteractiveLogin();

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async () =>
      HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>', false),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      })
    )
  );

  await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).rejects.toMatchObject({
    code: 'token_by_code_error',
  });
});

test('completeInteractiveLogin - should fail when issuer mismatches in resolver mode (handled by underlying SDK)', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  await serverClient.startInteractiveLogin();

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async () =>
      HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>', 'https://other-issuer.example/'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      })
    )
  );

  await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).rejects.toMatchObject({
    code: 'token_by_code_error',
  });
});

test('completeInteractiveLogin - should fail when transaction issuer is missing and id_token issuer mismatches', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  mockTransactionStore.get.mockResolvedValue({
    codeVerifier: '<code_verifier>',
    domain,
  });
  mockStateStore.get.mockResolvedValue(undefined);

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async () =>
      HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>', 'https://other-issuer.example/'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      })
    )
  );

  await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).rejects.toMatchObject({
    code: 'token_by_code_error',
  });
});

test('completeInteractiveLogin - should fail when transaction issuer is empty and id_token issuer mismatches', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  mockTransactionStore.get.mockResolvedValue({
    codeVerifier: '<code_verifier>',
    domain,
    issuer: '',
  });
  mockStateStore.get.mockResolvedValue(undefined);

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async () =>
      HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>', 'https://other-issuer.example/'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      })
    )
  );

  await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).rejects.toMatchObject({
    code: 'token_by_code_error',
  });
});

test('completeInteractiveLogin - should persist domain from transaction and ignore stale issuer', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  mockTransactionStore.get.mockResolvedValue({
    codeVerifier: '<code_verifier>',
    domain,
    issuer: 'https://stale-issuer.example/',
  });
  mockStateStore.get.mockResolvedValue(undefined);

  await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

  expect(mockStateStore.set).toHaveBeenCalledWith(
    '__a0_session',
    expect.objectContaining({
      domain,
    }),
    true,
    undefined
  );
});
test('completeInteractiveLogin - should not enforce issuer validation in static domain mode', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  await serverClient.startInteractiveLogin();

  const tokenResponse = new TokenResponse(
    accessToken,
    Math.floor(Date.now() / 1000) + 3600,
    '<id_token>',
    '<refresh_token>',
    '<scope>',
    asIdTokenClaims({ sub: 'user_123' })
  );

  const getTokenByCodeSpy = vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(tokenResponse);

  try {
    const result = await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(result.appState).toBeUndefined();
    expect(result.authorizationDetails).toBeUndefined();
  } finally {
    getTokenByCodeSpy.mockRestore();
  }
});

test('completeInteractiveLogin - should return the appState', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  mockTransactionStore.get.mockResolvedValue({ appState: { foo: '<bar>' } });

  const { appState } = await serverClient.completeInteractiveLogin<{ foo: string }>(
    new URL(`https://${domain}?code=123`)
  );

  expect(appState!.foo).toBe('<bar>');
});

test('completeInteractiveLogin - a same-user re-login refreshes user, sid and createdAt of the existing session', async () => {
  const now = Math.floor(Date.now() / 1000);
  const stateStore = {
    get: vi.fn().mockResolvedValue({
      user: { sub: 'user_123', iss: `https://${domain}/`, name: 'Old Name' },
      idToken: '<id_token_old>',
      refreshToken: '<refresh_token_old>',
      tokenSets: [],
      domain,
      internal: { sid: '<old_sid>', createdAt: now - 2 * 86400 },
    } as StateData),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn().mockResolvedValue({}), set: vi.fn(), delete: vi.fn() },
    stateStore,
  });
  const getTokenByCodeSpy = vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(
    new TokenResponse(
      '<access_token_new>',
      now + 500,
      '<id_token_new>',
      '<refresh_token_new>',
      '<scope>',
      asIdTokenClaims({
        iss: `https://${domain}/`,
        sub: 'user_123',
        name: 'New Name',
        sid: '<new_sid>',
        iat: now,
        exp: now + 500,
      })
    )
  );

  try {
    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    const saved = stateStore.set.mock.calls[0]![1] as StateData;
    expect(saved.user!.name).toBe('New Name');
    expect(saved.internal.sid).toBe('<new_sid>');
    expect(saved.internal.createdAt).toBeGreaterThanOrEqual(now);
  } finally {
    getTokenByCodeSpy.mockRestore();
  }
});

test('completeInteractiveLogin - should delete stored transaction', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  mockTransactionStore.get.mockResolvedValue({ state: 'xyz' });

  await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

  expect(mockTransactionStore.delete).toBeCalled();
});

describe('enableParallelTransactions', () => {
  const secret = '<secret>';

  const makeParallelClient = () =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enableParallelTransactions: true,
      stateStore: new DefaultStateStore({ secret }),
      transactionStore: new DefaultTransactionStore({ secret }),
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

  test('startInteractiveLogin - embeds a distinct state in each authorization url when enabled', async () => {
    const serverClient = makeParallelClient();

    const url1 = await serverClient.startInteractiveLogin();
    const url2 = await serverClient.startInteractiveLogin();

    const state1 = url1.searchParams.get('state');
    const state2 = url2.searchParams.get('state');

    expect(state1).toBeTypeOf('string');
    expect(state2).toBeTypeOf('string');
    expect(state1).not.toBe(state2);
  });

  test('startInteractiveLogin - sends no state when disabled (default), as before', async () => {
    const transactionStore = new DefaultTransactionStore({ secret });
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret }),
      transactionStore,
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

    const url = await serverClient.startInteractiveLogin();
    expect(url.searchParams.has('state')).toBe(false);
    const transaction = await transactionStore.get('__a0_tx');
    expect(transaction).not.toHaveProperty('state');
    expect(transaction).not.toHaveProperty('expiresAt');

    // A callback without a state completes the login, as before.
    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));
    await expect(transactionStore.get('__a0_tx')).resolves.toBeUndefined();

    // An `authorizationParams.state` is sent as is.
    const custom = await serverClient.startInteractiveLogin({ authorizationParams: { state: 'custom-state' } });
    expect(custom.searchParams.getAll('state')).toEqual(['custom-state']);
  });

  test('completeInteractiveLogin - routes concurrent logins by state and cleans up only its own transaction', async () => {
    const serverClient = makeParallelClient();

    const url1 = await serverClient.startInteractiveLogin();
    const url2 = await serverClient.startInteractiveLogin();
    const state1 = url1.searchParams.get('state')!;
    const state2 = url2.searchParams.get('state')!;

    // First tab completes with its own state.
    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123&state=${state1}`));
    // Second tab is unaffected by the first and still completes.
    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123&state=${state2}`));

    // The first transaction was deleted (and only it); replaying it now fails.
    await expect(
      serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123&state=${state1}`))
    ).rejects.toThrow(MissingTransactionError);
  });

  test('completeInteractiveLogin - throws MissingTransactionError when the callback state has no matching transaction', async () => {
    const serverClient = makeParallelClient();

    await serverClient.startInteractiveLogin();

    await expect(
      serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123&state=${crypto.randomUUID()}`))
    ).rejects.toThrow(MissingTransactionError);
  });

  test('completeInteractiveLogin - forwards the stored state as expectedState to the token exchange', async () => {
    const serverClient = makeParallelClient();

    const url = await serverClient.startInteractiveLogin();
    const state = url.searchParams.get('state')!;

    const tokenResponse = new TokenResponse(
      accessToken,
      Math.floor(Date.now() / 1000) + 3600,
      '<id_token>',
      '<refresh_token>',
      '<scope>',
      asIdTokenClaims({ sub: 'user_123' })
    );
    const getTokenByCodeSpy = vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(tokenResponse);

    try {
      await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123&state=${state}`));

      expect(getTokenByCodeSpy).toHaveBeenCalled();
      expect(getTokenByCodeSpy.mock.calls[0]![0]).toBeInstanceOf(URL);
      expect(getTokenByCodeSpy.mock.calls[0]![1]).toEqual(expect.objectContaining({ expectedState: state }));
    } finally {
      getTokenByCodeSpy.mockRestore();
    }
  });

  test('completeInteractiveLogin - a callback without state looks up the fixed identifier, so a parallel login is not found', async () => {
    const serverClient = makeParallelClient();
    await serverClient.startInteractiveLogin();

    await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).rejects.toThrow(
      MissingTransactionError
    );
  });

  test('completeInteractiveLogin - a login started before the flag was turned on still completes, and only without a state', async () => {
    const stores = { stateStore: new DefaultStateStore({ secret }), transactionStore: new DefaultTransactionStore({ secret }) };
    const options = { domain, clientId: '<client_id>', clientSecret: '<client_secret>', authorizationParams: { redirect_uri: '/test_redirect_uri' } };
    const url = await new ServerClient({ ...options, ...stores }).startInteractiveLogin();
    expect(url.searchParams.has('state')).toBe(false);
    const after = new ServerClient({ ...options, ...stores, enableParallelTransactions: true });

    // A callback with a state looks under that state, and does not use the transaction under the fixed identifier.
    await expect(
      after.completeInteractiveLogin(new URL(`https://${domain}?code=123&state=${crypto.randomUUID()}`))
    ).rejects.toThrow(MissingTransactionError);
    await expect(stores.transactionStore.get('__a0_tx')).resolves.toBeDefined();

    // The login sent no state, so its callback carries none and finds the transaction directly.
    await after.completeInteractiveLogin(new URL(`https://${domain}?code=123`));
    await expect(stores.transactionStore.get('__a0_tx')).resolves.toBeUndefined();
  });

  test('completeInteractiveLogin - a login started with the flag on is not found once the flag is off', async () => {
    const stores = { stateStore: new DefaultStateStore({ secret }), transactionStore: new DefaultTransactionStore({ secret }) };
    const options = { domain, clientId: '<client_id>', clientSecret: '<client_secret>', authorizationParams: { redirect_uri: '/test_redirect_uri' } };
    const url = await new ServerClient({ ...options, ...stores, enableParallelTransactions: true }).startInteractiveLogin();
    const state = url.searchParams.get('state')!;

    await expect(
      new ServerClient({ ...options, ...stores }).completeInteractiveLogin(new URL(`https://${domain}?code=123&state=${state}`))
    ).rejects.toThrow(MissingTransactionError);
  });

  test('startInteractiveLogin - with pushed authorization requests, sends the state in the PAR request and stores it by state', async () => {
    let parBody: URLSearchParams | undefined;
    server.use(
      http.post(mockOpenIdConfiguration.pushed_authorization_request_endpoint, async ({ request }) => {
        parBody = new URLSearchParams(await request.text());
        return HttpResponse.json({ request_uri: 'request_uri_123', expires_in: 60 }, { status: 201 });
      })
    );
    const transactionStore = new DefaultTransactionStore({ secret });
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enableParallelTransactions: true,
      stateStore: new DefaultStateStore({ secret }),
      transactionStore,
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

    await serverClient.startInteractiveLogin({ pushedAuthorizationRequests: true });

    const state = parBody?.get('state');
    expect(state).toMatch(/^[0-9a-f-]{36}$/);
    await expect(transactionStore.get(`__a0_tx${state}`)).resolves.toEqual(expect.objectContaining({ state }));
  });

  test('completeInteractiveLogin - without the flag, a failed callback leaves its transaction, as before', async () => {
    const transactionStore = new DefaultTransactionStore({ secret });
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret }),
      transactionStore,
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });
    await serverClient.startInteractiveLogin();

    // The fixed identifier holds the latest login, and nothing tells whose callback this is, so it is left.
    await expect(
      serverClient.completeInteractiveLogin(new URL(`https://${domain}?error=access_denied`))
    ).rejects.toThrow(TokenByCodeError);
    await expect(transactionStore.get('__a0_tx')).resolves.toBeDefined();
  });

  test('completeInteractiveLogin - an error callback deletes its transaction', async () => {
    const transactionStore = new DefaultTransactionStore({ secret });
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enableParallelTransactions: true,
      stateStore: new DefaultStateStore({ secret }),
      transactionStore,
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });
    const state = (await serverClient.startInteractiveLogin()).searchParams.get('state')!;

    await expect(
      serverClient.completeInteractiveLogin(new URL(`https://${domain}?error=access_denied&state=${state}`))
    ).rejects.toThrow();

    // A failed callback can't be completed again, so its transaction does not linger until it expires.
    await expect(transactionStore.get(`__a0_tx${state}`)).resolves.toBeUndefined();
  });

  test.each([
    ['a path', '../../other'],
    ['an oversized value', 'a'.repeat(4096)],
    ['an uppercase UUID', '00000000-0000-4000-8000-00000000000A'],
  ])('completeInteractiveLogin - rejects %s as state before touching the store', async (_, state) => {
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enableParallelTransactions: true,
      stateStore: new DefaultStateStore({ secret }),
      transactionStore,
    });
    const url = new URL(`https://${domain}?code=123`);
    url.searchParams.set('state', state);

    await expect(serverClient.completeInteractiveLogin(url)).rejects.toThrow(MissingTransactionError);
    expect(transactionStore.get).not.toHaveBeenCalled();
  });

  test('completeLinkUser - still works with parallel transactions enabled (stateless link callback)', async () => {
    const mockTransactionStore = {
      get: vi.fn().mockResolvedValue({ codeVerifier: '<code_verifier>' }),
      set: vi.fn(),
      delete: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enableParallelTransactions: true,
      transactionStore: mockTransactionStore,
      stateStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
        deleteByLogoutToken: vi.fn(),
      },
    });

    await serverClient.completeLinkUser(new URL(`https://${domain}?code=123`));

    // The link callback carries no `state`, so both get and delete fall back to the fixed
    // identifier — the same one `startLinkUser` writes to — rather than a state-scoped name.
    expect(mockTransactionStore.get).toHaveBeenCalledWith('__a0_tx', undefined);
    expect(mockTransactionStore.delete).toHaveBeenCalledWith('__a0_tx', undefined);
  });

  test('startInteractiveLogin - a consumer identifier ending in "_" yields exactly one separator (__txn_<state>)', async () => {
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enableParallelTransactions: true,
      transactionIdentifier: '__txn_',
      transactionStore: mockTransactionStore,
      stateStore: new DefaultStateStore({ secret }),
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

    const url = await serverClient.startInteractiveLogin();
    const state = url.searchParams.get('state')!;

    // The identifier owns its separator: no extra "_" is inserted by the engine.
    expect(mockTransactionStore.set).toHaveBeenCalledWith(`__txn_${state}`, expect.anything(), false, undefined);
    // Guard against a regression that would produce a double underscore.
    expect(mockTransactionStore.set.mock.calls[0]![0]).not.toContain('__txn__');
  });

  test('startInteractiveLogin - single mode returns the consumer identifier verbatim ("__txn_" stays "__txn_")', async () => {
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      // enableParallelTransactions defaults to false.
      transactionIdentifier: '__txn_',
      transactionStore: mockTransactionStore,
      stateStore: new DefaultStateStore({ secret }),
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

    const url = await serverClient.startInteractiveLogin();

    // Single mode sends no state, and uses the identifier verbatim.
    expect(url.searchParams.has('state')).toBe(false);
    expect(mockTransactionStore.set).toHaveBeenCalledWith('__txn_', expect.any(Object), false, undefined);
    expect(mockTransactionStore.set.mock.calls[0]![1]).not.toHaveProperty('state');
    expect(mockTransactionStore.set.mock.calls[0]![1]).not.toHaveProperty('expiresAt');
  });
});

test('completeInteractiveLogin - should call cookieHandler.setCookie with custom cookie options', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const cookieHandlerMock = {
    setCookie: vi.fn(),
    getCookie: vi.fn(),
    getCookies: vi.fn().mockReturnValue([]),
    deleteCookie: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore: new StatelessStateStore(
      {
        secret: 'abc',
        cookie: {
          name: '__a0_s',
          sameSite: 'none',
          secure: false,
          path: '/custom_path',
        },
      },
      cookieHandlerMock
    ),
  });

  mockTransactionStore.get.mockResolvedValue({ appState: { foo: '<bar>' } });

  await serverClient.completeInteractiveLogin<{ foo: string }>(new URL(`https://${domain}?code=123`));

  expect(cookieHandlerMock.setCookie).toHaveBeenCalledWith(
    expect.any(String),
    expect.anything(),
    expect.objectContaining({ path: '/custom_path', secure: false, sameSite: 'none' }),
    undefined
  );
});

test('completeLinkUser - should throw when no transaction', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(serverClient.completeLinkUser(new URL(`https://${domain}?code=123&state=abc`))).rejects.toThrowError(
    'The transaction is missing.'
  );
});

test('completeLinkUser - should throw an error when token exchange failed', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn().mockResolvedValue({}),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.completeLinkUser(new URL(`https://${domain}?code=<code_should_fail>`))
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_code_error',
      message: 'There was an error while trying to request a token.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('completeLinkUser - should return the appState', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  mockTransactionStore.get.mockResolvedValue({ appState: { foo: '<bar>' } });

  const { appState } = await serverClient.completeLinkUser<{ foo: string }>(new URL(`https://${domain}?code=123`));

  expect(appState!.foo).toBe('<bar>');
});

test('completeLinkUser - should delete stored transaction', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  mockTransactionStore.get.mockResolvedValue({ state: 'xyz' });

  await serverClient.completeLinkUser(new URL(`https://${domain}?code=123`));

  expect(mockTransactionStore.delete).toBeCalled();
});

test('completeUnlinkUser - should throw when no transaction', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(serverClient.completeUnlinkUser(new URL(`https://${domain}?code=123&state=abc`))).rejects.toThrowError(
    'The transaction is missing.'
  );
});

test('completeUnlinkUser - should throw an error when token exchange failed', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn().mockResolvedValue({}),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.completeUnlinkUser(new URL(`https://${domain}?code=<code_should_fail>`))
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_code_error',
      message: 'There was an error while trying to request a token.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('completeUnlinkUser - should return the appState', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  mockTransactionStore.get.mockResolvedValue({ appState: { foo: '<bar>' } });

  const { appState } = await serverClient.completeUnlinkUser<{ foo: string }>(new URL(`https://${domain}?code=123`));

  expect(appState!.foo).toBe('<bar>');
});

test('completeUnlinkUser - should delete stored transaction', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  mockTransactionStore.get.mockResolvedValue({ state: 'xyz' });

  await serverClient.completeUnlinkUser(new URL(`https://${domain}?code=123`));

  expect(mockTransactionStore.delete).toBeCalled();
});

test('loginBackchannel - should store the access token from the token endpoint', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  await serverClient.loginBackchannel({ loginHint: { sub: '<sub>' }, bindingMessage: '<binding_message>' });

  const stateData = mockStateStore.set.mock.calls[0]?.[1];

  expect(stateData.tokenSets.length).toBe(1);
  expect(stateData.tokenSets[0].accessToken).toBe(accessToken);
});

test('loginBackchannel - should store the access token from the token endpoint when passing audience and binding_message', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      audience: '<audience>',
    },
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  await serverClient.loginBackchannel({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
  });

  const stateData = mockStateStore.set.mock.calls[0]?.[1];

  expect(stateData.tokenSets.length).toBe(1);
  expect(stateData.tokenSets[0].accessToken).toBe(accessTokenWithAudienceAndBindingMessage);
});

test('loginBackchannel - should support RAR', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      audience: '<audience>',
    },
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  const response = await serverClient.loginBackchannel({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
    authorizationParams: {
      authorization_details: JSON.stringify([
        {
          type: 'accepted',
        },
      ]),
    },
  });

  // When we send authorization_details, we should get it back in the response
  expect(response.authorizationDetails?.[0]!.type).toBe('accepted');
});

test('loginBackchannel - should use default scopes when no scope provided', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await serverClient.loginBackchannel({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
  });

  expect(lastBackchannelScope).toBe('openid profile email offline_access');
});

test('loginBackchannel - should always include openid in scope even when custom scope provided', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await serverClient.loginBackchannel({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
    authorizationParams: {
      scope: 'read:data write:data',
    },
  });

  expect(lastBackchannelScope).toBe('openid read:data write:data');
});

test('loginBackchannel - should not duplicate openid when already present in custom scope', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await serverClient.loginBackchannel({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
    authorizationParams: {
      scope: 'openid read:data',
    },
  });

  const scope = lastBackchannelScope;
  expect(scope).toBe('openid read:data');
  // Verify openid appears only once
  expect(scope?.split(' ').filter((s) => s === 'openid').length).toBe(1);
});

test('loginBackchannel - should throw an error when bc-authorize failed', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      should_fail_authorize: true,
    },
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.loginBackchannel({ loginHint: { sub: '<sub>' }, bindingMessage: '<binding_message>' })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'backchannel_authentication_error',
      message: 'There was an error when trying to use Client-Initiated Backchannel Authentication.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('loginBackchannel - should throw an error when token exchange failed', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      should_fail_token_exchange: true,
    },
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.loginBackchannel({ loginHint: { sub: '<sub>' }, bindingMessage: '<binding_message>' })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'backchannel_authentication_error',
      message: 'There was an error when trying to use Client-Initiated Backchannel Authentication.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('loginBackchannel - should use default scopes when no scope provided', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const spy = vi.spyOn(serverClient.authClient, 'backchannelAuthentication');

  await serverClient.loginBackchannel({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
  });

  expect(spy).toHaveBeenCalledWith(
    expect.objectContaining({
      authorizationParams: expect.objectContaining({
        scope: 'openid profile email offline_access',
      }),
    }),
    undefined
  );

  spy.mockRestore();
});

test('loginBackchannel - should always include openid in scope even when custom scope provided', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const spy = vi.spyOn(serverClient.authClient, 'backchannelAuthentication');

  await serverClient.loginBackchannel({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
    authorizationParams: {
      scope: 'read:data write:data',
    },
  });

  expect(spy).toHaveBeenCalledWith(
    expect.objectContaining({
      authorizationParams: expect.objectContaining({
        scope: 'openid read:data write:data',
      }),
    }),
    undefined
  );

  spy.mockRestore();
});

test('loginBackchannel - should not duplicate openid when already present in custom scope', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const spy = vi.spyOn(serverClient.authClient, 'backchannelAuthentication');

  await serverClient.loginBackchannel({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
    authorizationParams: {
      scope: 'openid read:data',
    },
  });

  const callArgs = spy.mock.calls[0]![0];
  const scope = callArgs.authorizationParams?.scope;

  expect(scope).toBe('openid read:data');
  // Verify openid appears only once
  expect(scope?.split(' ').filter((s) => s === 'openid').length).toBe(1);

  spy.mockRestore();
});

test('loginWithCustomTokenExchange - should persist session after successful exchange', async () => {
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(undefined),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: { audience: 'https://api.example.com' },
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  await serverClient.loginWithCustomTokenExchange({
    subjectToken: 'external-token-123',
    subjectTokenType: 'urn:acme:legacy-token',
    audience: 'https://api.example.com',
  });

  expect(mockStateStore.set).toHaveBeenCalledOnce();
  const stateData = mockStateStore.set.mock.calls[0]?.[1];
  expect(stateData.tokenSets.length).toBe(1);
  expect(stateData.tokenSets[0].audience).toBe('https://api.example.com');
  expect(stateData.tokenSets[0].accessToken).toBeDefined();
});

test('loginWithCustomTokenExchange - should use "default" audience when none provided', async () => {
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(undefined),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  await serverClient.loginWithCustomTokenExchange({
    subjectToken: 'external-token-123',
    subjectTokenType: 'urn:acme:legacy-token',
  });

  const stateData = mockStateStore.set.mock.calls[0]?.[1];
  expect(stateData.tokenSets[0].audience).toBe('default');
});

test('loginWithCustomTokenExchange - should persist domain on session', async () => {
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(undefined),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  await serverClient.loginWithCustomTokenExchange({
    subjectToken: 'external-token-123',
    subjectTokenType: 'urn:acme:legacy-token',
  });

  const stateData = mockStateStore.set.mock.calls[0]?.[1];
  expect(stateData.domain).toBe(domain);
});

test('loginWithCustomTokenExchange - should call stateStore.set with removeIfExists=true (session fixation)', async () => {
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(undefined),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  await serverClient.loginWithCustomTokenExchange({
    subjectToken: 'external-token-123',
    subjectTokenType: 'urn:acme:legacy-token',
  });

  // Third arg to stateStore.set is removeIfExists — must be true to prevent session fixation
  expect(mockStateStore.set.mock.calls[0]?.[2]).toBe(true);
});

test('loginWithCustomTokenExchange - should throw when exchange fails', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  await expect(
    serverClient.loginWithCustomTokenExchange({
      subjectToken: '<refresh_token_should_fail>',
      subjectTokenType: 'urn:acme:legacy-token',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      name: 'TokenExchangeError',
      code: 'token_exchange_error',
    })
  );
});

test('loginWithCustomTokenExchange - should allow getAccessToken to return the token after login', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: { audience: 'https://api.example.com' },
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
  });

  await serverClient.loginWithCustomTokenExchange({
    subjectToken: 'external-token-123',
    subjectTokenType: 'urn:acme:legacy-token',
    audience: 'https://api.example.com',
  });

  const tokenSet = await serverClient.getAccessToken();
  expect(tokenSet.accessToken).toBeDefined();
  expect(tokenSet.audience).toBe('https://api.example.com');
});

test('customTokenExchange - should return token response without persisting session', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const result = await serverClient.customTokenExchange({
    subjectToken: 'external-token-123',
    subjectTokenType: 'urn:acme:legacy-token',
    audience: 'https://api.example.com',
  });

  expect(result.accessToken).toBeDefined();
  expect(result.expiresAt).toBeGreaterThan(0);
  expect(mockStateStore.set).not.toHaveBeenCalled();
  expect(mockStateStore.get).not.toHaveBeenCalled();
});

test('customTokenExchange - should return act claim when actor token is used', async () => {
  const mockTokenResponse = new TokenResponse('<access_token>', Date.now() / 1000 + 60);
  mockTokenResponse.act = { sub: 'service-account-id' };
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken').mockResolvedValue(mockTokenResponse);

  try {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    const result = await serverClient.customTokenExchange({
      subjectToken: 'user-token',
      subjectTokenType: 'urn:acme:user-token',
      actorToken: 'service-token',
      actorTokenType: 'urn:acme:service-token',
    });

    expect(result.act).toEqual({ sub: 'service-account-id' });
    expect(exchangeSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        actorToken: 'service-token',
        actorTokenType: 'urn:acme:service-token',
      }),
      undefined
    );
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('loginWithCustomTokenExchange - should persist act claim on session user when actor token is used', async () => {
  const idToken = await generateToken(domain, 'user_123', '<client_id>');
  const mockTokenResponse = new TokenResponse('<access_token>', Date.now() / 1000 + 60, idToken);
  mockTokenResponse.claims = { sub: 'user_123', iss: `https://${domain}/`, aud: '<client_id>', iat: 0, exp: 0, act: { sub: 'service-account-id' } };
  mockTokenResponse.act = { sub: 'service-account-id' };
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken').mockResolvedValue(mockTokenResponse);

  try {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
    });

    await serverClient.loginWithCustomTokenExchange({
      subjectToken: 'user-token',
      subjectTokenType: 'urn:acme:user-token',
      actorToken: 'service-token',
      actorTokenType: 'urn:acme:service-token',
    });

    const session = await serverClient.getSession();
    expect(session?.user?.act).toEqual({ sub: 'service-account-id' });
    expect(exchangeSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        actorToken: 'service-token',
        actorTokenType: 'urn:acme:service-token',
      }),
      undefined
    );
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('customTokenExchange - should throw when exchange fails', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  await expect(
    serverClient.customTokenExchange({
      subjectToken: '<refresh_token_should_fail>',
      subjectTokenType: 'urn:acme:legacy-token',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      name: 'TokenExchangeError',
      code: 'token_exchange_error',
    })
  );
});

test('getUserInfo - delegates to authClient.getUserInfo with the supplied options and returns the response unchanged', async () => {
  const fixture = { sub: 'user_123', email: 'jane@example.com', name: 'Jane' };
  const getUserInfoSpy = vi.spyOn(AuthClient.prototype, 'getUserInfo').mockResolvedValue(fixture);

  try {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    const result = await serverClient.getUserInfo({
      accessToken: '<access_token>',
      expectedSubject: 'user_123',
    });

    expect(getUserInfoSpy).toHaveBeenCalledWith(
      {
        accessToken: '<access_token>',
        expectedSubject: 'user_123',
      },
      undefined
    );
    expect(result).toEqual(fixture);
  } finally {
    getUserInfoSpy.mockRestore();
  }
});

test('getUserInfo - propagates UserInfoError from authClient', async () => {
  const getUserInfoSpy = vi
    .spyOn(AuthClient.prototype, 'getUserInfo')
    .mockRejectedValue(new Auth0AuthJs.UserInfoError('userinfo failed'));

  try {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await expect(
      serverClient.getUserInfo({ accessToken: '<access_token>' })
    ).rejects.toBeInstanceOf(Auth0AuthJs.UserInfoError);
  } finally {
    getUserInfoSpy.mockRestore();
  }
});

test('getUserInfo - resolves the domain in resolver mode then delegates (does not throw the authClient getter error)', async () => {
  const fixture = { sub: 'user_123' };
  const getUserInfoSpy = vi.spyOn(AuthClient.prototype, 'getUserInfo').mockResolvedValue(fixture);
  const domainResolver = vi.fn().mockResolvedValue(domain);

  try {
    const serverClient = new ServerClient({
      domain: domainResolver,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    const storeOptions = { request: { headers: { host: 'example.test' } } };
    const result = await serverClient.getUserInfo({ accessToken: '<access_token>' }, storeOptions);

    expect(domainResolver).toHaveBeenCalledWith(storeOptions);
    expect(getUserInfoSpy).toHaveBeenCalledTimes(1);
    expect(result).toEqual(fixture);
  } finally {
    getUserInfoSpy.mockRestore();
  }
});

test('getUserInfo - forwards requestOptions to authClient.getUserInfo', async () => {
  const fixture = { sub: 'user_123' };
  const getUserInfoSpy = vi.spyOn(AuthClient.prototype, 'getUserInfo').mockResolvedValue(fixture);

  try {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    const controller = new AbortController();
    const requestOptions = { signal: controller.signal };
    await serverClient.getUserInfo({ accessToken: '<access_token>' }, undefined, requestOptions);

    expect(getUserInfoSpy).toHaveBeenCalledWith({ accessToken: '<access_token>' }, requestOptions);
  } finally {
    getUserInfoSpy.mockRestore();
  }
});

test('getUserInfo - end-to-end through the HTTP layer returns claims and sends the supplied token as a Bearer header', async () => {
  let capturedAuthHeader: string | null = null;
  server.use(
    http.get(`https://${domain}/userinfo`, ({ request }) => {
      capturedAuthHeader = request.headers.get('authorization');
      return HttpResponse.json({ sub: 'user_123', email: 'jane@example.com', name: 'Jane Doe' });
    })
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  const result = await serverClient.getUserInfo({ accessToken: '<a_user_access_token>' });

  expect(result.sub).toBe('user_123');
  expect(result.email).toBe('jane@example.com');
  expect(capturedAuthHeader).toBe('Bearer <a_user_access_token>');
});

test('getUserInfo - end-to-end wraps a /userinfo 401 in UserInfoError', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  await expect(
    serverClient.getUserInfo({ accessToken: '<userinfo_401>' })
  ).rejects.toBeInstanceOf(Auth0AuthJs.UserInfoError);
});

test('loginWithCustomTokenExchange - should return authorizationDetails when RAR was used', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn().mockResolvedValue(undefined), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async () => {
      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
        authorization_details: [{ type: 'accepted' }],
      });
    })
  );

  const result = await serverClient.loginWithCustomTokenExchange({
    subjectToken: 'external-token-123',
    subjectTokenType: 'urn:acme:legacy-token',
    extra: { authorization_details: JSON.stringify([{ type: 'accepted' }]) },
  });

  expect(result.authorizationDetails?.[0]!.type).toBe('accepted');
});

test('loginWithCustomTokenExchange - should resolve domain via resolver function', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(undefined),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  await serverClient.loginWithCustomTokenExchange(
    {
      subjectToken: 'external-token-123',
      subjectTokenType: 'urn:acme:legacy-token',
    },
    { req: 'store-options' } as unknown as never
  );

  expect(domainResolver).toHaveBeenCalledWith({ req: 'store-options' });
  expect(mockStateStore.set).toHaveBeenCalledOnce();
  const stateData = mockStateStore.set.mock.calls[0]?.[1];
  expect(stateData.domain).toBe(domain);
});

test('getUser - should return from the cache', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: '<audience>',
        accessToken: '<access_token>',
        expiresAt: (Date.now() + 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const user = await serverClient.getUser();

  expect(user).toStrictEqual(stateData.user);
});

test('getUser - should return undefined when nothing in the cache', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  const user = await serverClient.getUser();

  expect(user).toBeUndefined();
});

test('getUser - should return undefined when session domain does not match', async () => {
  const domainResolver = vi.fn().mockResolvedValue('other.local');
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const user = await serverClient.getUser();

  expect(user).toBeUndefined();
});

test('getUser - should return undefined when session domain is missing in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const user = await serverClient.getUser();

  expect(user).toBeUndefined();
});

test('getUser - should return user for legacy resolver-mode session when user.iss matches resolved domain', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>', iss: `https://${domain}/` },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const user = await serverClient.getUser();

  expect(user).toStrictEqual(stateData.user);
});

test('getSession - should return from the cache', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: '<audience>',
        accessToken: '<access_token>',
        expiresAt: (Date.now() + 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const sessionData = await serverClient.getSession();

  expect(sessionData!.user).toStrictEqual(stateData.user);
  expect(sessionData!.refreshToken).toStrictEqual(stateData.refreshToken);
  expect(sessionData!.idToken).toStrictEqual(stateData.idToken);
  expect(sessionData!.tokenSets.length).toEqual(stateData.tokenSets.length);
  expect(sessionData!.internal).toBeUndefined();
});

test('getSession - should return undefined when nothing in the cache', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  const sessionData = await serverClient.getSession();

  expect(sessionData).toBeUndefined();
});

test('getSession - should return undefined when session domain does not match', async () => {
  const domainResolver = vi.fn().mockResolvedValue('other.local');
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const sessionData = await serverClient.getSession();

  expect(sessionData).toBeUndefined();
});

test('getSession - should return session for legacy resolver-mode session when user.iss matches resolved domain', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>', iss: `https://${domain}/` },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const sessionData = await serverClient.getSession();

  expect(sessionData).toBeDefined();
  expect(sessionData!.user).toStrictEqual(stateData.user);
});

test('getAccessToken - should throw when nothing in cache', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue(null);

  await expect(serverClient.getAccessToken()).rejects.toThrowError(
    'No access token found and a refresh token was not provided. The user needs to re-authenticate.'
  );
});

test('getAccessToken - should throw when nothing in cache in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue(null);

  await expect(serverClient.getAccessToken()).rejects.toThrowError(
    'Unable to retrieve access token without a logged in user.'
  );
});

test('getAccessToken - should throw when session domain does not match', async () => {
  const domainResolver = vi.fn().mockResolvedValue('other.local');
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.getAccessToken()).rejects.toThrowError(MissingSessionError);
});

test('getAccessToken - should throw when session domain is missing in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.getAccessToken()).rejects.toThrowError(MissingSessionError);
});

test('getAccessToken - should return cached token for legacy resolver-mode session when user.iss matches resolved domain', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>', iss: `https://${domain}/` },
    idToken: '<id_token>',
    refreshToken: undefined,
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() + 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessToken();

  expect(accessTokenResult.accessToken).toBe('<access_token>');
});

test('getAccessToken - should throw when no refresh token but access token expired', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: 0,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.getAccessToken()).rejects.toThrowError(
    'The access token has expired and a refresh token was not provided. The user needs to re-authenticate.'
  );
});

test('getAccessToken - should refresh token in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
    authorizationParams: {
      audience: '<audience>',
      redirect_uri: '',
    },
  });

  const stateData: StateData = {
    user: { sub: 'user_123', name: 'Old Name' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: '<audience>',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const tokenResponse = new TokenResponse(
    accessToken,
    Math.floor(Date.now() / 1000) + 3600,
    '<id_token>',
    '<refresh_token>',
    '<scope>',
    asIdTokenClaims({ sub: 'user_123', name: 'New Name' })
  );

  const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(tokenResponse);

  try {
    const accessTokenResult = await serverClient.getAccessToken();

    expect(accessTokenResult.accessToken).toBe(accessToken);
    expect(refreshSpy).toHaveBeenCalled();
    expect(mockStateStore.set).toHaveBeenCalled();
    // The session is of the same user as the refreshed ID token, so the user follows its claims.
    const persistedState = mockStateStore.set.mock.calls[0]?.[1] as StateData;
    expect(persistedState.user).toStrictEqual({ sub: 'user_123', name: 'New Name' });
    expect(persistedState.domain).toBe(domain);
  } finally {
    refreshSpy.mockRestore();
  }
});

test('getAccessToken - should migrate legacy resolver-mode session context from user.iss on refresh', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
    authorizationParams: {
      audience: '<audience>',
      redirect_uri: '',
    },
  });

  const stateData: StateData = {
    user: { sub: 'user_123', iss: `https://${domain}/`, name: 'Old Name' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: '<audience>',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const tokenResponse = new TokenResponse(
    accessToken,
    Math.floor(Date.now() / 1000) + 3600,
    '<id_token>',
    '<refresh_token>',
    '<scope>',
    asIdTokenClaims({ sub: 'user_123', iss: `https://${domain}/`, name: 'New Name' })
  );

  const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(tokenResponse);

  try {
    await serverClient.getAccessToken();

    const persistedState = mockStateStore.set.mock.calls[0]?.[1] as StateData;
    expect(persistedState.domain).toBe(domain);
    // The session is of the same user, so the refresh both migrates the domain and updates the user. The issuer stays.
    expect(persistedState.user).toStrictEqual({ sub: 'user_123', iss: `https://${domain}/`, name: 'New Name' });
    expect(refreshSpy).toHaveBeenCalled();
  } finally {
    refreshSpy.mockRestore();
  }
});

test('getAccessToken - should refresh token in static domain', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: 0,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const tokenResponse = new TokenResponse(
    accessToken,
    Math.floor(Date.now() / 1000) + 3600,
    '<id_token>',
    '<refresh_token>',
    '<scope>',
    asIdTokenClaims({ sub: 'user_123' })
  );

  const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(tokenResponse);

  try {
    const accessTokenResult = await serverClient.getAccessToken();

    expect(accessTokenResult.accessToken).toBe(accessToken);
    expect(refreshSpy).toHaveBeenCalled();
    expect(mockStateStore.set).toHaveBeenCalled();
  } finally {
    refreshSpy.mockRestore();
  }
});

describe('getAccessToken - a logout during the refresh is not undone (StatefulStateStore)', () => {
  test.each([
    ['with update()', true],
    ['without update()', false],
  ])('%s: returns the refreshed token, does not re-create the row and writes no cookie', async (_, withUpdate) => {
    const rows = new Map<string, StateData>();
    const sessionStore: SessionStore<unknown> = {
      get: async (id) => rows.get(id),
      set: async (id, data) => {
        rows.set(id, data);
      },
      delete: async (id) => {
        rows.delete(id);
      },
      deleteByLogoutToken: async () => {},
      ...(withUpdate && {
        update: async (id: string, data: StateData) => {
          if (!rows.has(id)) return false;
          rows.set(id, data);
          return true;
        },
      }),
    };
    const cookies = new Map<string, string>();
    const cookieHandler: CookieHandler<unknown> = {
      getCookie: (name) => cookies.get(name),
      getCookies: () => Object.fromEntries(cookies),
      setCookie: vi.fn((name: string, value: string) => {
        cookies.set(name, value);
      }),
      deleteCookie: vi.fn((name: string) => {
        cookies.delete(name);
      }),
    };
    const stateStore = new StatefulStateStore({ secret: '<secret>', store: sessionStore }, cookieHandler);
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
      stateStore,
    });

    // A logged-in session whose access token has expired.
    await stateStore.set(
      '__a0_session',
      {
        user: { sub: '<sub>' },
        idToken: '<id_token>',
        refreshToken: '<refresh_token>',
        tokenSets: [{ audience: 'default', accessToken: '<old_access_token>', expiresAt: 0, scope: '<scope>' }],
        internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
      },
      true
    );
    const cookieWritesAtLogin = vi.mocked(cookieHandler.setCookie).mock.calls.length;

    // The logout (for example from another tab) deletes the row while the refresh is in flight.
    const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockImplementation(async () => {
      rows.clear();
      return new TokenResponse(
        accessToken,
        Math.floor(Date.now() / 1000) + 3600,
        '<id_token>',
        '<refresh_token>',
        '<scope>',
        asIdTokenClaims({ sub: '<sub>' })
      );
    });

    try {
      const result = await serverClient.getAccessToken();

      expect(result.accessToken).toBe(accessToken);
      expect(rows.size).toBe(0);
      expect(vi.mocked(cookieHandler.setCookie).mock.calls.length).toBe(cookieWritesAtLogin);
    } finally {
      refreshSpy.mockRestore();
    }
  });
});

describe('getAccessToken - a login during the refresh is not overwritten (StatefulStateStore)', () => {
  const makeSession = (sub: string, createdAt: number): StateData => ({
    user: { sub },
    idToken: `<id_token_${sub}>`,
    refreshToken: `<refresh_token_${sub}>`,
    tokenSets: [{ audience: 'default', accessToken: `<old_access_token_${sub}>`, expiresAt: 0, scope: '<scope>' }],
    internal: { sid: `<sid_${sub}>`, createdAt },
  });

  const setup = async () => {
    const rows = new Map<string, StateData>();
    const sessionStore: SessionStore<unknown> = {
      get: async (id) => rows.get(id),
      set: async (id, data) => {
        rows.set(id, data);
      },
      delete: async (id) => {
        rows.delete(id);
      },
      deleteByLogoutToken: async () => {},
    };
    const cookies = new Map<string, string>();
    const cookieHandler: CookieHandler<unknown> = {
      getCookie: (name) => cookies.get(name),
      getCookies: () => Object.fromEntries(cookies),
      setCookie: vi.fn((name: string, value: string) => {
        cookies.set(name, value);
      }),
      deleteCookie: vi.fn((name: string) => {
        cookies.delete(name);
      }),
    };
    const stateStore = new StatefulStateStore({ secret: '<secret>', store: sessionStore }, cookieHandler);
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
      stateStore,
    });

    const now = Math.floor(Date.now() / 1000);
    await stateStore.set('__a0_session', makeSession('user_a', now - 100), true);
    const [rowId] = [...rows.keys()];
    return { rows, rowId: rowId!, serverClient, now };
  };

  const refreshResponse = () =>
    new TokenResponse(
      accessToken,
      Math.floor(Date.now() / 1000) + 3600,
      '<id_token_user_a_refreshed>',
      '<refresh_token_user_a_rotated>',
      '<scope>',
      asIdTokenClaims({ sub: 'user_a', name: 'User A' })
    );

  test.each([
    ['without a hook', false],
    ['with a beforeSessionSaved hook', true],
  ])('%s: returns the refreshed token and keeps the session of the new login as it is', async (_, withHook) => {
    const { rows, rowId, serverClient, now } = await setup();
    const sessionB = makeSession('user_b', now);

    // Another login (another tab, another user) replaces the session while the refresh is in flight.
    const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockImplementation(async () => {
      rows.set(rowId, sessionB);
      return refreshResponse();
    });
    const beforeSessionSaved = vi.fn((stateData: StateData) => stateData);

    try {
      const result = await serverClient.getAccessToken(
        { refresh: true },
        undefined,
        undefined,
        withHook ? { beforeSessionSaved } : undefined
      );

      expect(result.accessToken).toBe(accessToken);
      expect(rows.get(rowId)).toEqual(sessionB);
      // The tokens of user A never reach the session of user B, not even through the hook.
      expect(beforeSessionSaved).not.toHaveBeenCalled();
    } finally {
      refreshSpy.mockRestore();
    }
  });

  test('a refresh token that another refresh rotated meanwhile is still the same login: the refreshed tokens are saved', async () => {
    const { rows, rowId, serverClient } = await setup();

    const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockImplementation(async () => {
      // Another request refreshed the same login and rotated the refresh token: same sid and createdAt.
      rows.set(rowId, { ...rows.get(rowId)!, refreshToken: '<refresh_token_user_a_rotated_elsewhere>' });
      return refreshResponse();
    });

    try {
      await serverClient.getAccessToken({ refresh: true });

      expect(rows.get(rowId)?.refreshToken).toBe('<refresh_token_user_a_rotated>');
      expect(rows.get(rowId)?.user?.sub).toBe('user_a');
    } finally {
      refreshSpy.mockRestore();
    }
  });
});

describe('getAccessToken - user claims on refresh', () => {
  const issuer = `https://${domain}/`;
  const loginAudience = '<login_audience>';
  const loginScope = 'openid profile email offline_access';
  const oldUser = { sub: 'user_123', iss: issuer, name: 'Old Name', nickname: 'old', locale: 'en' };
  const refreshedClaims = { sub: 'user_123', iss: issuer, name: 'New Name', nickname: 'new' };

  const createStoreWithExpiredSession = async ({
    user = oldUser,
    tokenSet = { audience: 'default', scope: '<scope>' },
  }: { user?: Record<string, unknown>; tokenSet?: { audience: string; scope: string; requestedScope?: string } } = {}) => {
    const stateStore = new DefaultStateStore({ secret: '<secret>' });
    await stateStore.set('__a0_session', {
      user: user as StateData['user'],
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [{ ...tokenSet, accessToken: '<access_token>', expiresAt: 0 }],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    });
    return stateStore;
  };

  const createServerClient = (stateStore: StateStore, authorizationParams?: { audience?: string; scope?: string }) =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
      authorizationParams,
    });

  test('should update the user from the claims of the refreshed ID token', async () => {
    const stateStore = await createStoreWithExpiredSession();
    const serverClient = createServerClient(stateStore);
    const refreshSpy = vi
      .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
      .mockResolvedValue(
        new TokenResponse(accessToken, Math.floor(Date.now() / 1000) + 3600, '<id_token_2>', '<refresh_token_2>', '<scope>', asIdTokenClaims(refreshedClaims))
      );

    try {
      await serverClient.getAccessToken();

      // The profile change shows up without a new login, and a claim the new ID token does not carry (`locale`) is kept.
      await expect(serverClient.getUser()).resolves.toStrictEqual({ ...oldUser, ...refreshedClaims });
      const session = await serverClient.getSession();
      expect(session?.idToken).toBe('<id_token_2>');
      expect(session?.user).toStrictEqual({ ...oldUser, ...refreshedClaims });
    } finally {
      refreshSpy.mockRestore();
    }
  });

  test('should update the user from the ID token that Auth0 returns, and keep the claims of the login', async () => {
    const stateStore = await createStoreWithExpiredSession({
      user: { ...oldUser, sid: '<sid_at_login>', auth_time: 1_700_000_000, amr: ['pwd', 'mfa'] },
    });
    const serverClient = createServerClient(stateStore);
    // Like the ID token of a real refresh, this one has no `amr`, `acr` or `nonce`.
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () =>
        HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>', undefined, { name: 'New Name' }),
          expires_in: 60,
          token_type: 'Bearer',
          scope: '<scope>',
        })
      )
    );

    await serverClient.getAccessToken();

    const user = await serverClient.getUser();
    expect(user).toMatchObject({
      sub: 'user_123',
      iss: issuer,
      name: 'New Name',
      sid: '<sid_at_login>',
      auth_time: 1_700_000_000,
      amr: ['pwd', 'mfa'],
    });
    // Claims the new ID token does not carry keep their stored values.
    expect(user).toMatchObject({ nickname: 'old', locale: 'en' });
  });

  test('should keep the user when the refresh response has no ID token', async () => {
    const stateStore = await createStoreWithExpiredSession();
    const serverClient = createServerClient(stateStore);
    const refreshSpy = vi
      .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
      .mockResolvedValue(new TokenResponse(accessToken, Math.floor(Date.now() / 1000) + 3600, undefined, undefined, '<scope>'));

    try {
      await serverClient.getAccessToken();

      await expect(serverClient.getUser()).resolves.toStrictEqual(oldUser);
      expect((await serverClient.getSession())?.idToken).toBe('<id_token>');
    } finally {
      refreshSpy.mockRestore();
    }
  });

  // Every refresh with an ID token updates the user. The claims of an ID token follow the scope of the request, so a
  // claim the new ID token does not carry keeps its stored value, whatever the refresh asked for.
  const refreshWith = async (options: Record<string, unknown> | undefined) => {
    const stateStore = await createStoreWithExpiredSession({
      tokenSet: { audience: loginAudience, scope: loginScope },
    });
    const serverClient = createServerClient(stateStore, { audience: loginAudience, scope: loginScope });
    const tokenResponse = new TokenResponse(
      accessToken,
      Math.floor(Date.now() / 1000) + 3600,
      '<id_token_2>',
      '<refresh_token_2>',
      '<scope>',
      asIdTokenClaims(refreshedClaims)
    );
    const refreshSpy = vi
      .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
      .mockImplementation((async (refreshOptions: { fullResponse?: boolean }) =>
        refreshOptions.fullResponse ? { data: tokenResponse, response: new Response() } : tokenResponse) as never);

    try {
      await serverClient.getAccessToken(options);
      expect(refreshSpy).toHaveBeenCalledTimes(1);
      return serverClient;
    } finally {
      refreshSpy.mockRestore();
    }
  };

  test.each([
    { call: 'no options', options: undefined },
    { call: 'the audience of the login', options: { audience: loginAudience } },
    { call: 'a scope that includes the scope of the login', options: { scope: `${loginScope} read:orders` } },
    { call: 'fullResponse', options: { fullResponse: true } },
    { call: 'another audience', options: { audience: '<other_audience>' } },
    { call: 'a scope that leaves out part of the scope of the login', options: { scope: 'openid read:orders', mergeScopes: false } },
    { call: 'another audience and a narrower scope', options: { audience: '<other_audience>', scope: 'openid' } },
  ])('should update the user and keep the claims the new ID token does not carry, with $call', async ({ options }) => {
    const serverClient = await refreshWith(options);

    await expect(serverClient.getUser()).resolves.toStrictEqual({ ...oldUser, ...refreshedClaims });
    expect((await serverClient.getSession())?.idToken).toBe('<id_token_2>');
  });

  test('a refresh that asks for less than the login never removes a claim, also after an earlier narrower refresh', async () => {
    // The login asked for `email`. A refresh for `openid` alone comes back with `sub` only, and #367 saves it in place
    // of the login token set, so its key becomes `openid`. A later refresh for `openid profile` must still not remove
    // `email`, which it did not ask for.
    const loginUser = { sub: 'user_123', iss: issuer, name: 'Name', email: 'user@example.com', email_verified: true };
    const stateStore = await createStoreWithExpiredSession({
      user: loginUser,
      tokenSet: { audience: loginAudience, scope: loginScope },
    });
    const serverClient = createServerClient(stateStore, { audience: loginAudience, scope: loginScope });
    const refreshSpy = vi
      .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
      .mockResolvedValueOnce(
        new TokenResponse(accessToken, 0, '<id_token_2>', undefined, 'openid', asIdTokenClaims({ sub: 'user_123', iss: issuer }))
      )
      .mockResolvedValueOnce(
        new TokenResponse(
          accessToken,
          Math.floor(Date.now() / 1000) + 3600,
          '<id_token_3>',
          undefined,
          'openid profile',
          asIdTokenClaims({ sub: 'user_123', iss: issuer, name: 'New Name' })
        )
      );

    try {
      await serverClient.getAccessToken({ scope: 'openid', mergeScopes: false });
      await serverClient.getAccessToken({ scope: 'openid profile', mergeScopes: false });

      expect(refreshSpy).toHaveBeenCalledTimes(2);
      await expect(serverClient.getUser()).resolves.toStrictEqual({ ...loginUser, name: 'New Name' });
    } finally {
      refreshSpy.mockRestore();
    }
  });
});

test('getAccessToken - should return from the cache when not expired and no refresh token', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: undefined,
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() + 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessToken();

  expect(accessTokenResult.accessToken).toBe('<access_token>');
});

test('getAccessToken - should return from the cache when not expired', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() + 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessToken();

  expect(accessTokenResult.accessToken).toBe('<access_token>');
});

test('getAccessToken - should return from the cache when not expired and using scopes', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '',
      scope: '<scope>',
    },
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() + 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessToken();

  expect(accessTokenResult.accessToken).toBe('<access_token>');
});

test('getAccessToken - should return from auth0 when access_token expired', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
    authorizationParams: {
      audience: '<audience>',
      redirect_uri: '',
    },
  });

  const stateData: StateData = {
    user: { sub: 'user_123' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: '<audience>',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
      {
        audience: '<another_audience>',
        accessToken: '<another_access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<another_scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessToken();

  const args = mockStateStore.set.mock.calls[0];
  const state = args?.[1];

  expect(accessTokenResult.accessToken).toBe(accessToken);
  expect(state.tokenSets.length).toBe(2);
});

test('getAccessToken - without an audience, should refresh the token set of the latest login in place, not store it under the client audience', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
    authorizationParams: {
      audience: '<audience>',
      redirect_uri: '',
    },
  });

  const stateData: StateData = {
    user: { sub: 'user_123' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: '<audience_2>',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessToken();

  const args = mockStateStore.set.mock.calls[0];
  const state = args?.[1];

  // The refresh requests no audience, so Auth0 issues it for the audience of the session's refresh token: the only
  // login was for '<audience_2>', so it is stored and returned under that, not under the client's '<audience>'.
  expect(accessTokenResult.accessToken).toBe(accessToken);
  expect(accessTokenResult.audience).toBe('<audience_2>');
  expect(state.tokenSets.length).toBe(1);
  expect(state.tokenSets[0].audience).toBe('<audience_2>');
  expect(state.tokenSets[0].accessToken).toBe(accessToken);
});

test('getAccessToken - should return from auth0 and append to the state when scope differ', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
    authorizationParams: {
      audience: '<audience>',
      redirect_uri: '',
      scope: '<scope>',
    },
  });

  const stateData: StateData = {
    user: { sub: 'user_123' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: '<audience>',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope2>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessToken();

  const args = mockStateStore.set.mock.calls[0];
  const state = args?.[1];

  expect(accessTokenResult.accessToken).toBe(accessToken);
  expect(state.tokenSets.length).toBe(2);
});

test('getAccessToken - should throw an error when refresh_token grant failed', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token_should_fail>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.getAccessToken()).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_refresh_token_error',
      message: 'The access token has expired and there was an error while trying to refresh it.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('getAccessToken - should support new signature with audience option', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const result = await serverClient.getAccessToken({ audience: '<audience>' });

  expect(result.accessToken).toBe(accessToken);
  expect(result.audience).toBe('<audience>');
});

test('getAccessToken - should support new signature with scope option', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: 'openid profile',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const result = await serverClient.getAccessToken({ scope: 'read:data write:data' });

  expect(result.accessToken).toBe(accessToken);
  expect(result.scope).toBe('read:data write:data');
});

test('getAccessToken - should support new signature with both audience and scope options', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: 'openid profile',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const result = await serverClient.getAccessToken({
    audience: '<new_audience>',
    scope: 'read:data write:data',
  });

  expect(result.accessToken).toBe(accessToken);
  expect(result.audience).toBe('<new_audience>');
  expect(result.scope).toBe('read:data write:data');
});

test('getAccessToken - should pass options and storeOptions correctly with new signature', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const storeOptions = { someOption: 'value' };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  await serverClient.getAccessToken({ audience: '<audience>' }, storeOptions);

  expect(mockStateStore.get).toHaveBeenCalledWith('__a0_session', storeOptions);
  expect(mockStateStore.set).toHaveBeenCalledWith('__a0_session', expect.anything(), false, storeOptions);
});

test('getAccessToken - should verify authClient receives correct parameters with audience', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const spy = vi.spyOn(serverClient.authClient, 'getTokenByRefreshToken');

  await serverClient.getAccessToken({ audience: 'https://api.example.com' });

  expect(spy).toHaveBeenCalledWith(
    {
      refreshToken: '<refresh_token>',
      audience: 'https://api.example.com',
    },
    undefined
  );

  spy.mockRestore();
});

test('getAccessToken - should verify authClient receives correct parameters with scope', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const spy = vi.spyOn(serverClient.authClient, 'getTokenByRefreshToken');

  await serverClient.getAccessToken({ scope: 'read:data write:data' });

  expect(spy).toHaveBeenCalledWith(
    {
      refreshToken: '<refresh_token>',
      scope: 'read:data write:data',
    },
    undefined
  );

  spy.mockRestore();
});

test('getAccessToken - should verify authClient receives correct parameters with both audience and scope', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const spy = vi.spyOn(serverClient.authClient, 'getTokenByRefreshToken');

  await serverClient.getAccessToken({
    audience: 'https://api.example.com',
    scope: 'openid profile read:data',
  });

  expect(spy).toHaveBeenCalledWith(
    {
      refreshToken: '<refresh_token>',
      audience: 'https://api.example.com',
      scope: 'openid profile read:data',
    },
    undefined
  );

  spy.mockRestore();
});

test('getAccessToken - should correctly handle empty options object with storeOptions', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      audience: '<configured_audience>',
    },
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: '<configured_audience>',
        accessToken: '<cached_access_token>',
        expiresAt: (Date.now() + 500000) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const storeOptions = { customOption: 'value' };
  const result = await serverClient.getAccessToken({}, storeOptions);

  expect(result.accessToken).toBe('<cached_access_token>');
  expect(result.audience).toBe('<configured_audience>');
  expect(mockStateStore.get).toHaveBeenCalledWith('__a0_session', storeOptions);
});

test('getAccessToken - should not send audience/scope to Auth0 when called with legacy storeOptions-only signature', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const spy = vi.spyOn(serverClient.authClient, 'getTokenByRefreshToken');

  await serverClient.getAccessToken();

  expect(spy).toHaveBeenCalledWith(
    {
      refreshToken: '<refresh_token>',
    },
    undefined
  );

  spy.mockRestore();
});

describe('getAccessToken - configured audience and scope are not sent on a refresh', () => {
  const configuredAudience = 'https://configured.example.com';
  const configuredScope = 'openid profile email offline_access';

  function setup(tokenSets: StateData['tokenSets']) {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      authorizationParams: { audience: configuredAudience, scope: configuredScope },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });
    mockStateStore.get.mockResolvedValue({
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets,
      internal: { sid: '<sid>', createdAt: Date.now() },
    } as StateData);
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByRefreshToken');
    return { serverClient, mockStateStore, spy };
  }

  const expired = (Date.now() - 500) / 1000;

  test('with empty options and storeOptions, sends neither and updates the configured entry', async () => {
    const { serverClient, mockStateStore, spy } = setup([
      { audience: configuredAudience, accessToken: '<access_token>', expiresAt: expired, scope: '<granted_scope>' },
    ]);

    const result = await serverClient.getAccessToken({}, { customOption: 'value' });

    expect(spy).toHaveBeenCalledWith({ refreshToken: '<refresh_token>' }, undefined);
    expect(result.audience).toBe(configuredAudience);
    const saved = mockStateStore.set.mock.calls[0]![1] as StateData;
    expect(saved.tokenSets).toHaveLength(1);
    expect(saved.tokenSets[0]!.audience).toBe(configuredAudience);
  });

  test('with refresh only, sends neither', async () => {
    const { serverClient, spy } = setup([
      { audience: configuredAudience, accessToken: '<access_token>', expiresAt: (Date.now() + 500000) / 1000, scope: configuredScope },
    ]);

    await serverClient.getAccessToken({ refresh: true }, {});

    expect(spy).toHaveBeenCalledWith({ refreshToken: '<refresh_token>' }, undefined);
  });

  test('with only an audience, sends that audience and no scope', async () => {
    const { serverClient, spy } = setup([
      { audience: configuredAudience, accessToken: '<access_token>', expiresAt: (Date.now() + 500000) / 1000, scope: configuredScope },
    ]);

    await serverClient.getAccessToken({ audience: 'https://other.example.com' }, {});

    expect(spy).toHaveBeenCalledWith(
      { refreshToken: '<refresh_token>', audience: 'https://other.example.com' },
      undefined
    );
  });

  test('with only a scope, sends that scope merged with the configured one and no audience', async () => {
    const { serverClient, spy } = setup([
      { audience: configuredAudience, accessToken: '<access_token>', expiresAt: expired, scope: configuredScope },
    ]);

    await serverClient.getAccessToken({ scope: 'read:data' }, {});

    expect(spy).toHaveBeenCalledWith(
      { refreshToken: '<refresh_token>', scope: `${configuredScope} read:data` },
      undefined
    );
  });

  test('with a scope and mergeScopes: false, sends that scope alone', async () => {
    const { serverClient, spy } = setup([
      { audience: configuredAudience, accessToken: '<access_token>', expiresAt: expired, scope: configuredScope },
    ]);

    await serverClient.getAccessToken({ scope: 'read:data', mergeScopes: false }, {});

    expect(spy).toHaveBeenCalledWith({ refreshToken: '<refresh_token>', scope: 'read:data' }, undefined);
  });

  test('still looks up a cached token with the configured audience and scope', async () => {
    const { serverClient, spy } = setup([
      { audience: configuredAudience, accessToken: '<cached>', expiresAt: (Date.now() + 500000) / 1000, scope: configuredScope },
    ]);

    const result = await serverClient.getAccessToken({}, {});

    expect(result.accessToken).toBe('<cached>');
    expect(spy).not.toHaveBeenCalled();
  });
});

test('getAccessToken - should request a fresh token per audience using MRRT (cache keyed by audience)', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  // Cache already holds a valid token for the default audience.
  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<cached_default_token>',
        expiresAt: (Date.now() + 500000) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  // Requesting a different audience must not return the cached default token;
  // it should exchange the refresh token for the new audience.
  const result = await serverClient.getAccessToken({ audience: 'https://other-api.example.com' });

  expect(result.accessToken).toBe(accessToken);
  expect(result.audience).toBe('https://other-api.example.com');
  expect(mockStateStore.set).toHaveBeenCalled();
});

test('getAccessToken - should support audience option in resolver mode when domain matches', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const result = await serverClient.getAccessToken({ audience: '<resolver_audience>' });

  expect(result.accessToken).toBe(accessToken);
  expect(result.audience).toBe('<resolver_audience>');
  expect(domainResolver).toHaveBeenCalled();
});

test('getAccessToken - should throw in resolver mode when session domain does not match even with audience option', async () => {
  const domainResolver = vi.fn().mockResolvedValue('other.local');
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.getAccessToken({ audience: '<resolver_audience>' })).rejects.toThrowError(
    MissingSessionError
  );
});

test('getAccessToken - should pass resolved storeOptions to the resolver in resolver mode with options', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const storeOptions = { tenantScopedOption: 'value' };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  await serverClient.getAccessToken({ audience: '<resolver_audience>' }, storeOptions);

  expect(mockStateStore.get).toHaveBeenCalledWith('__a0_session', storeOptions);
  expect(mockStateStore.set).toHaveBeenCalledWith('__a0_session', expect.anything(), false, storeOptions);
});

test('getAccessToken - should support scope-only down-scoping in resolver mode when domain matches', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: 'read:data write:data',
      },
    ],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const result = await serverClient.getAccessToken({ scope: 'read:data' });

  expect(result.accessToken).toBe(accessToken);
  expect(result.scope).toBe('read:data');
  expect(domainResolver).toHaveBeenCalled();
});

test('getAccessToken - should return cached token when requested scope is a subset of the cached scope, regardless of order', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  // Cached token grants 'read:data write:data' and is still valid.
  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<cached_access_token>',
        expiresAt: (Date.now() + 500000) / 1000,
        scope: 'read:data write:data',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  // Requesting the same scopes in a different order must be a cache hit (no network call).
  const result = await serverClient.getAccessToken({ scope: 'write:data read:data' });

  expect(result.accessToken).toBe('<cached_access_token>');
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('getAccessTokenForConnection - should throw when nothing in cache', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue(null);

  await expect(serverClient.getAccessTokenForConnection({ connection: '<connection>' })).rejects.toThrowError(
    'A refresh token was not found but is required to be able to retrieve an access token for a connection.'
  );
});

test('getAccessTokenForConnection - should throw when nothing in cache in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  mockStateStore.get.mockResolvedValue(null);

  await expect(serverClient.getAccessTokenForConnection({ connection: '<connection>' })).rejects.toThrowError(
    'Unable to retrieve an access token for a connection without a logged in user.'
  );
});

test('getAccessTokenForConnection - should throw when session domain does not match', async () => {
  const domainResolver = vi.fn().mockResolvedValue('other.local');
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.getAccessTokenForConnection({ connection: '<connection>' })).rejects.toThrowError(
    MissingSessionError
  );
});

test('getAccessTokenForConnection - should throw when session domain is missing in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.getAccessTokenForConnection({ connection: '<connection>' })).rejects.toThrowError(
    MissingSessionError
  );
});

test('getAccessTokenForConnection - should return cached token for legacy resolver-mode session when user.iss matches resolved domain', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>', iss: `https://${domain}/` },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        accessToken: '<connection_access_token>',
        expiresAt: (Date.now() + 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const result = await serverClient.getAccessTokenForConnection({ connection: '<connection>' });
  expect(result.accessToken).toBe('<connection_access_token>');
});

test('getAccessTokenForConnection - should throw when no refresh token', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.getAccessTokenForConnection({ connection: '<connection>' })).rejects.toThrowError(
    'A refresh token was not found but is required to be able to retrieve an access token for a connection.'
  );
});

test('getAccessTokenForConnection - should refresh token in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const tokenResponse = new TokenResponse(
    accessToken,
    Math.floor(Date.now() / 1000) + 3600,
    '<id_token>',
    '<refresh_token>',
    '<scope>',
    asIdTokenClaims({ sub: 'user_123' })
  );

  const tokenSpy = vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockResolvedValue(tokenResponse);

  try {
    const tokenSet = await serverClient.getAccessTokenForConnection({ connection: '<connection>' });

    expect(tokenSet.accessToken).toBe(accessToken);
    expect(tokenSpy).toHaveBeenCalled();
    expect(mockStateStore.set).toHaveBeenCalled();
  } finally {
    tokenSpy.mockRestore();
  }
});

test('getAccessTokenForConnection - should refresh token in static domain', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const tokenResponse = new TokenResponse(
    accessToken,
    Math.floor(Date.now() / 1000) + 3600,
    '<id_token>',
    '<refresh_token>',
    '<scope>',
    asIdTokenClaims({ sub: 'user_123' })
  );

  const tokenSpy = vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockResolvedValue(tokenResponse);

  try {
    const tokenSet = await serverClient.getAccessTokenForConnection({ connection: '<connection>' });

    expect(tokenSet.accessToken).toBe(accessToken);
    expect(tokenSpy).toHaveBeenCalled();
    expect(mockStateStore.set).toHaveBeenCalled();
  } finally {
    tokenSpy.mockRestore();
  }
});

test('getAccessTokenForConnection - should pass login_hint when calling auth0', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
    authorizationParams: {
      audience: '<audience>',
      redirect_uri: '',
    },
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        loginHint: '<login_hint>',
        expiresAt: (Date.now() - 500) / 1000,
        accessToken: '<access_token_for_connection>',
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenForConnectionResult = await serverClient.getAccessTokenForConnection({
    connection: '<connection>',
    loginHint: '<login_hint>',
  });

  const args = mockStateStore.set.mock.calls[0];
  const state = args?.[1];

  expect(accessTokenForConnectionResult.accessToken).toBe(accessTokenWithLoginHint);
  expect(state.connectionTokenSets.length).toBe(1);
  expect(state.connectionTokenSets[0].accessToken).toBe(accessTokenForConnectionResult.accessToken);
});

test('getAccessTokenForConnection - should return from the cache when not expired', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        expiresAt: (Date.now() + 500) / 1000,
        accessToken: '<access_token_for_connection>',
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessTokenForConnection({ connection: '<connection>' });

  expect(accessTokenResult.accessToken).toBe('<access_token_for_connection>');
});

test('getAccessTokenForConnection - should return from the cache when not expired and no refresh token', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: undefined,
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        expiresAt: (Date.now() + 500) / 1000,
        accessToken: '<access_token_for_connection>',
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessTokenForConnection({ connection: '<connection>' });

  expect(accessTokenResult.accessToken).toBe('<access_token_for_connection>');
});

test('getAccessTokenForConnection - should return from auth0 when access_token expired', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
    authorizationParams: {
      audience: '<audience>',
      redirect_uri: '',
    },
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        expiresAt: (Date.now() - 500) / 1000,
        accessToken: '<access_token_for_connection>',
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenForConnectionResult = await serverClient.getAccessTokenForConnection({ connection: '<connection>' });

  const args = mockStateStore.set.mock.calls[0];
  const state = args?.[1];

  expect(accessTokenForConnectionResult.accessToken).toBe(accessToken);
  expect(state.connectionTokenSets.length).toBe(1);
  expect(state.connectionTokenSets[0].accessToken).toBe(accessTokenForConnectionResult.accessToken);
});

test('getAccessTokenForConnection - should return from auth0 append to the state when connection differ', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
    authorizationParams: {
      audience: '<audience>',
      redirect_uri: '',
    },
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection_2>',
        expiresAt: (Date.now() - 500) / 1000,
        accessToken: '<access_token_for_connection>',
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenForConnectionResult = await serverClient.getAccessTokenForConnection({ connection: '<connection>' });

  const args = mockStateStore.set.mock.calls[0];
  const state = args?.[1];

  expect(accessTokenForConnectionResult.accessToken).toBe(accessToken);
  expect(state.connectionTokenSets.length).toBe(2);
});

test('getAccessTokenForConnection - should throw an error when refresh_token grant failed', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token_should_fail>',
    tokenSets: [
      {
        audience: '<audience>',
        accessToken: '<access_token>',
        expiresAt: (Date.now() - 500) / 1000,
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  await expect(serverClient.getAccessTokenForConnection({ connection: '<connection>' })).rejects.toMatchObject({
    code: 'token_for_connection_error',
    cause: expect.objectContaining({
      error: '<error_code>',
      error_description: '<error_description>',
    }),
  });
});

test('getAccessTokenForConnection - multi-account: returns the entry matching the requested loginHint, not the first', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        loginHint: 'work@example.com',
        expiresAt: (Date.now() + 500) / 1000,
        accessToken: '<access_token_work>',
        scope: '<scope>',
      },
      {
        connection: '<connection>',
        loginHint: 'personal@example.com',
        expiresAt: (Date.now() + 500) / 1000,
        accessToken: '<access_token_personal>',
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessTokenForConnection({
    connection: '<connection>',
    loginHint: 'personal@example.com',
  });

  expect(accessTokenResult.accessToken).toBe('<access_token_personal>');
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('getAccessTokenForConnection - no-hint call still returns a single cached entry without a network exchange', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        expiresAt: (Date.now() + 500) / 1000,
        accessToken: '<access_token_for_connection>',
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessTokenForConnection({ connection: '<connection>' });

  expect(accessTokenResult.accessToken).toBe('<access_token_for_connection>');
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('getAccessTokenForConnection - empty loginHint is treated as no hint and returns the unhinted cached entry', async () => {
  let tokenEndpointCalls = 0;
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, () => {
      tokenEndpointCalls++;
      return HttpResponse.json({
        access_token: '<new_access_token_for_connection>',
        expires_in: 86400,
        scope: '<scope>',
        token_type: 'Bearer',
      });
    })
  );

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        expiresAt: (Date.now() + 500) / 1000,
        accessToken: '<access_token_for_connection>',
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const accessTokenResult = await serverClient.getAccessTokenForConnection({
    connection: '<connection>',
    loginHint: '',
  });

  expect(accessTokenResult.accessToken).toBe('<access_token_for_connection>');
  expect(tokenEndpointCalls).toBe(0);
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('getAccessTokenForConnection - miss on loginHint falls through to a fresh exchange and appends a new entry', async () => {
  let capturedLoginHint: string | null = null;
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      const info = await request.formData();
      capturedLoginHint = info.get('login_hint') as string | null;
      return HttpResponse.json({
        access_token: accessTokenWithLoginHint,
        expires_in: 86400,
        scope: '<scope>',
        token_type: 'Bearer',
      });
    })
  );

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
    authorizationParams: { audience: '<audience>', redirect_uri: '' },
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        loginHint: 'a@example.com',
        expiresAt: (Date.now() + 500) / 1000,
        accessToken: '<access_token_a>',
        scope: '<scope>',
      },
      {
        connection: '<connection>',
        loginHint: 'b@example.com',
        expiresAt: (Date.now() + 500) / 1000,
        accessToken: '<access_token_b>',
        scope: '<scope>',
      },
    ],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  await serverClient.getAccessTokenForConnection({
    connection: '<connection>',
    loginHint: 'c@example.com',
  });

  const args = mockStateStore.set.mock.calls[0];
  const state = args?.[1];

  expect(capturedLoginHint).toBe('c@example.com');
  expect(state.connectionTokenSets.length).toBe(3);
  expect(state.connectionTokenSets[0].loginHint).toBe('a@example.com');
  expect(state.connectionTokenSets[1].loginHint).toBe('b@example.com');
  expect(state.connectionTokenSets[2].loginHint).toBe('c@example.com');
});

test('logout - should not delete session when domain does not match', async () => {
  const domainResolver = vi.fn().mockResolvedValue('other.local');
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const otherDomainConfig = {
    issuer: 'https://other.local/',
    authorization_endpoint: 'https://other.local/authorize',
    backchannel_authentication_endpoint: 'https://other.local/custom-authorize',
    token_endpoint: 'https://other.local/custom/token',
    end_session_endpoint: 'https://other.local/logout',
    pushed_authorization_request_endpoint: 'https://other.local/pushed-authorize',
    mtls_endpoint_aliases: {
      token_endpoint: 'https://mtls.other.local/oauth/token',
      userinfo_endpoint: 'https://mtls.other.local/userinfo',
      revocation_endpoint: 'https://mtls.other.local/oauth/revoke',
      pushed_authorization_request_endpoint: 'https://mtls.other.local/oauth/par',
    },
  };

  server.use(
    http.get('https://other.local/.well-known/openid-configuration', () => {
      return HttpResponse.json(otherDomainConfig);
    })
  );

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  const url = await serverClient.logout({ returnTo: '/test_redirect_uri' });

  expect(mockStateStore.delete).not.toHaveBeenCalled();
  expect(url.host).toBe('other.local');
});

test('logout - should return logout url when no session exists in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  mockStateStore.get.mockResolvedValue(null);

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const url = await serverClient.logout({ returnTo: '/test_redirect_uri' });

  expect(mockStateStore.delete).not.toHaveBeenCalled();
  expect(url.host).toBe(domain);
});

test('logout - should delete session when domains match in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  mockStateStore.get.mockResolvedValue(stateData);

  await serverClient.logout({ returnTo: '/test_redirect_uri' });

  expect(mockStateStore.delete).toHaveBeenCalled();
});

test('logout - should build the logout url', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const url = await serverClient.logout({
    returnTo: '/test_redirect_uri',
  });

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/logout');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('post_logout_redirect_uri')).toBe('/test_redirect_uri');
  expect(url.searchParams.size).toBe(2);
});

test('logout - should clear the cookie with custom cookie options', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const cookieHandlerMock = {
    setCookie: vi.fn(),
    getCookie: vi.fn(),
    getCookies: vi.fn().mockReturnValue({ '__a0_session_xyz.0': 'cookie_value' }),
    deleteCookie: vi.fn(),
  };

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const stateStore = new StatelessStateStore(
    {
      secret: 'abc',
      cookie: {
        name: '__a0_session_xyz',
        sameSite: 'none',
        secure: false,
        path: '/custom_path',
      },
    },
    cookieHandlerMock
  );
  vi.spyOn(stateStore, 'get').mockResolvedValue(stateData);

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore,
    stateIdentifier: '__a0_session_xyz',
  });
  await serverClient.logout({
    returnTo: '/test_redirect_uri',
  });

  expect(cookieHandlerMock.deleteCookie).toHaveBeenCalledWith(
    '__a0_session_xyz.0',
    undefined,
    expect.objectContaining({ path: '/custom_path', sameSite: 'none', secure: false })
  );
});

test('handleBackchannelLogout - should throw when no refresh token provided', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  await expect(serverClient.handleBackchannelLogout(undefined as any)).rejects.toThrowError('Missing Logout Token');
});

test('handleBackchannelLogout - should throw when logout token is missing issuer in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  await expect(serverClient.handleBackchannelLogout('not-a-jwt')).rejects.toThrowError(
    'Logout token is missing an issuer'
  );
});

test('handleBackchannelLogout - should treat non-string issuer as missing', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ iss: 123 })).toString('base64url');
  const token = `${header}.${payload}.`;

  await expect(serverClient.handleBackchannelLogout(token)).rejects.toThrowError('Logout token is missing an issuer');
});

test('handleBackchannelLogout - should throw when issuer does not match the resolved domain in resolver mode', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const logoutToken = await generateToken('other.example.auth0.com', '<sub>', '<client_id>');
  const verifyLogoutTokenSpy = vi.spyOn(AuthClient.prototype, 'verifyLogoutToken');

  try {
    await expect(serverClient.handleBackchannelLogout(logoutToken)).rejects.toThrowError(
      'Logout token issuer does not match the resolved domain'
    );
  } finally {
    verifyLogoutTokenSpy.mockRestore();
  }

  expect(verifyLogoutTokenSpy).not.toHaveBeenCalled();
});

test('handleBackchannelLogout - should delete session by logout token in static mode', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: mockStateStore,
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>');
  const verifyLogoutTokenSpy = vi
    .spyOn(AuthClient.prototype, 'verifyLogoutToken')
    .mockResolvedValue({ sid: '<sid>', sub: '<sub>', iss: `https://${domain}/` });

  try {
    await serverClient.handleBackchannelLogout(logoutToken);
  } finally {
    verifyLogoutTokenSpy.mockRestore();
  }

  // Static mode now forwards the verified `iss` returned by verifyLogoutToken, matching resolver mode.
  expect(mockStateStore.deleteByLogoutToken).toHaveBeenCalledWith(
    { sid: '<sid>', sub: '<sub>', iss: `https://${domain}/` },
    undefined
  );
});

test('handleBackchannelLogout - should delete session by logout token in resolver mode', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: mockStateStore,
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>');
  const verifyLogoutTokenSpy = vi
    .spyOn(AuthClient.prototype, 'verifyLogoutToken')
    .mockResolvedValue({ sid: '<sid>', sub: '<sub>', iss: `https://${domain}/` });

  try {
    await serverClient.handleBackchannelLogout(logoutToken);
  } finally {
    verifyLogoutTokenSpy.mockRestore();
  }

  expect(mockStateStore.deleteByLogoutToken).toHaveBeenCalledWith(
    { sid: '<sid>', sub: '<sub>', iss: `https://${domain}/` },
    undefined
  );
});

test('handleBackchannelLogout - should fall back to the decoded issuer in resolver mode when verifyLogoutToken returns no iss', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: mockStateStore,
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>');
  // An older @auth0/auth0-auth-js (allowed by the ^1.17.0 range) returns only `sid` and `sub`.
  const verifyLogoutTokenSpy = vi
    .spyOn(AuthClient.prototype, 'verifyLogoutToken')
    .mockResolvedValue({ sid: '<sid>', sub: '<sub>' });

  try {
    await serverClient.handleBackchannelLogout(logoutToken);
  } finally {
    verifyLogoutTokenSpy.mockRestore();
  }

  expect(mockStateStore.deleteByLogoutToken).toHaveBeenCalledWith(
    { sid: '<sid>', sub: '<sub>', iss: `https://${domain}/` },
    undefined
  );
});

test('handleBackchannelLogout - cross-issuer isolation: only the matching-issuer session is deleted', async () => {
  const sessions = [
    { id: 'A', sub: '<sub>', sid: '<sid>', iss: `https://${domain}/` },
    { id: 'B', sub: '<sub>', sid: '<sid>', iss: 'https://other.example.com/' },
  ];
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(async (claims: LogoutTokenClaims) => {
      for (let i = sessions.length - 1; i >= 0; i--) {
        const s = sessions[i]!;
        const matches =
          (claims.sub === undefined || s.sub === claims.sub) &&
          (claims.sid === undefined || s.sid === claims.sid) &&
          (claims.iss === undefined || s.iss === claims.iss);
        if (matches) {
          sessions.splice(i, 1);
        }
      }
    }),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: mockStateStore,
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>');
  const verifyLogoutTokenSpy = vi
    .spyOn(AuthClient.prototype, 'verifyLogoutToken')
    .mockResolvedValue({ sid: '<sid>', sub: '<sub>', iss: `https://${domain}/` });

  try {
    await serverClient.handleBackchannelLogout(logoutToken);
  } finally {
    verifyLogoutTokenSpy.mockRestore();
  }

  expect(sessions).toHaveLength(1);
  expect(sessions[0]!.id).toBe('B');
});

test('handleBackchannelLogout - backward compatibility: a store that ignores iss still deletes by sub/sid', async () => {
  const sessions = [{ id: 'A', sub: '<sub>', sid: '<sid>' }];
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(async (claims: LogoutTokenClaims) => {
      for (let i = sessions.length - 1; i >= 0; i--) {
        if (sessions[i]!.sub === claims.sub && sessions[i]!.sid === claims.sid) {
          sessions.splice(i, 1);
        }
      }
    }),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: mockStateStore,
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>');
  const verifyLogoutTokenSpy = vi
    .spyOn(AuthClient.prototype, 'verifyLogoutToken')
    .mockResolvedValue({ sid: '<sid>', sub: '<sub>', iss: `https://${domain}/` });

  try {
    await serverClient.handleBackchannelLogout(logoutToken);
  } finally {
    verifyLogoutTokenSpy.mockRestore();
  }

  expect(sessions).toHaveLength(0);
});

test('Telemetry - should include Auth0-Client header with server-js package info by default', async () => {
  let capturedHeader: string | null = null;
  server.use(
    http.get(`https://${domain}/.well-known/openid-configuration`, ({ request }) => {
      capturedHeader = request.headers.get('Auth0-Client');
      return HttpResponse.json(mockOpenIdConfiguration);
    })
  );

  // Mock the underlying AuthClient to disable caching and ensure the header is captured on every request
  const OriginalAuthClient = Auth0AuthJs.AuthClient;
  const spy = vi.spyOn(Auth0AuthJs, 'AuthClient').mockImplementation((options) => {
    return new OriginalAuthClient({ ...options, discoveryCache: { ttl: 0 } });
  });

  try {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    });

    await serverClient.startInteractiveLogin({
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

    expect(capturedHeader).toBeDefined();
    const decoded = JSON.parse(Buffer.from(capturedHeader!, 'base64').toString());
    expect(decoded.name).toBe('@auth0/auth0-server-js');
    expect(decoded.version).toMatch(/^\d+\.\d+\.\d+/);
  } finally {
    // Restore the underlying AuthClient
    spy.mockRestore();
  }
});

test('Telemetry - should allow custom telemetry name and version', async () => {
  let capturedHeader: string | null = null;
  server.use(
    http.get(`https://${domain}/.well-known/openid-configuration`, ({ request }) => {
      capturedHeader = request.headers.get('Auth0-Client');
      return HttpResponse.json(mockOpenIdConfiguration);
    })
  );

  // Mock the underlying AuthClient to disable caching and ensure the header is captured on every request
  const OriginalAuthClient = Auth0AuthJs.AuthClient;
  const spy = vi.spyOn(Auth0AuthJs, 'AuthClient').mockImplementation((options) => {
    return new OriginalAuthClient({ ...options, discoveryCache: { ttl: 0 } });
  });

  try {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
      telemetry: {
        name: 'my-custom-server-app',
        version: '3.0.0',
      },
    });

    await serverClient.startInteractiveLogin({
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

    expect(capturedHeader).toBeDefined();
    const decoded = JSON.parse(Buffer.from(capturedHeader!, 'base64').toString());
    expect(decoded.name).toBe('my-custom-server-app');
    expect(decoded.version).toBe('3.0.0');
  } finally {
    // Restore the underlying AuthClient
    spy.mockRestore();
  }
});

test('Telemetry - should not include Auth0-Client header when telemetry is disabled', async () => {
  let capturedHeader: string | null = null;
  server.use(
    http.get(`https://${domain}/.well-known/openid-configuration`, ({ request }) => {
      capturedHeader = request.headers.get('Auth0-Client');
      return HttpResponse.json(mockOpenIdConfiguration);
    })
  );
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
    telemetry: { enabled: false },
  });

  await serverClient.startInteractiveLogin({
    authorizationParams: { redirect_uri: '/test_redirect_uri' },
  });

  expect(capturedHeader).toBeNull();
});

test('Telemetry - should include Auth0-Client header in token requests', async () => {
  let capturedHeader: string | null = null;
  server.use(
    http.post(mockOpenIdConfiguration.backchannel_authentication_endpoint, async ({ request }) => {
      capturedHeader = request.headers.get('Auth0-Client');
      return HttpResponse.json({
        auth_req_id: 'auth_req_123',
        interval: 0.5,
        expires_in: 60,
      });
    })
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  await serverClient.loginBackchannel({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
  });

  expect(capturedHeader).toBeDefined();
  const decoded = JSON.parse(Buffer.from(capturedHeader!, 'base64').toString());
  expect(decoded.name).toBe('@auth0/auth0-server-js');
  expect(decoded.version).toMatch(/^\d+\.\d+\.\d+/);
});

test('passkey.register - should return the signup challenge and not write to the state store', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const result = await serverClient.passkey.register({ email: 'jane@example.com', name: 'Jane' });

  expect(result.authSession).toBe('auth_session_register_123');
  expect(result.authnParamsPublicKey.challenge).toBe('register_challenge');
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('passkey.challenge - should return the login challenge and not write to the state store', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const result = await serverClient.passkey.challenge();

  expect(result.authSession).toBe('auth_session_challenge_123');
  expect(result.authnParamsPublicKey.challenge).toBe('login_challenge');
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('passkey.getToken - should exchange the credential and store the access token', async () => {
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  await serverClient.passkey.getToken({
    authSession: 'auth_session_challenge_123',
    credential: fakePasskeyCredential,
  });

  const stateData = mockStateStore.set.mock.calls[0]?.[1];

  expect(stateData.tokenSets.length).toBe(1);
  expect(stateData.tokenSets[0].accessToken).toBe(accessToken);
});

test('passkey.getToken - should always include openid in a custom scope', async () => {
  let capturedScope: string | null = null;
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      // Passkey grant sends application/json (see note on the default handler).
      const info = (request.headers.get('content-type') ?? '').includes('application/json')
        ? new Map(Object.entries((await request.json()) as Record<string, unknown>))
        : await request.formData();
      capturedScope = info.get('scope')?.toString() ?? null;
      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: capturedScope ?? '<scope>',
      });
    })
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  await serverClient.passkey.getToken({
    authSession: 'auth_session_challenge_123',
    credential: fakePasskeyCredential,
    scope: 'profile email',
  });

  expect(capturedScope).toBe('openid profile email');
});

test('passkey.challenge - should throw when the challenge endpoint fails', async () => {
  server.use(
    http.post(`https://${domain}/passkey/challenge`, () => {
      return HttpResponse.json({ error: '<error_code>', error_description: '<error_description>' }, { status: 400 });
    })
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  await expect(serverClient.passkey.challenge()).rejects.toThrowError();
});

test('passkey.register - should throw when the register endpoint fails', async () => {
  server.use(
    http.post(`https://${domain}/passkey/register`, () => {
      return HttpResponse.json({ error: '<error_code>', error_description: '<error_description>' }, { status: 400 });
    })
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  await expect(serverClient.passkey.register({ email: 'jane@example.com', name: 'Jane' })).rejects.toThrowError();
});

test('passkey.getToken - should propagate an mfa_required error and not write to the state store', async () => {
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async () =>
      HttpResponse.json(
        {
          error: 'mfa_required',
          error_description: 'MFA required.',
          mfa_token: '<mfa_token>',
          mfa_requirements: { challenge: [{ type: 'otp' }] },
        },
        { status: 403 }
      )
    )
  );

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const error = await serverClient
    .passkey.getToken({ authSession: 'auth_session_challenge_123', credential: fakePasskeyCredential })
    .catch((e) => e);

  expect(isMfaRequiredError(error)).toBe(true);
  expect(error.cause.mfa_token).toBe('<mfa_token>');
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('passkey.getToken - should propagate an OrganizationValidationError and not write to the state store', async () => {
  // The returned ID token has no org_id claim, so validation against the requested
  // organization fails inside getTokenByPasskey (added in #200) before any session is written.
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async () =>
      HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      })
    )
  );

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const error = await serverClient.passkey
    .getToken({
      authSession: 'auth_session_challenge_123',
      credential: fakePasskeyCredential,
      organization: 'org_123',
    })
    .catch((e) => e);

  expect(error).toBeInstanceOf(Auth0AuthJs.OrganizationValidationError);
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('passkey.getToken - should return the authorizationDetails when present in the response', async () => {
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async () =>
      HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
        authorization_details: [{ type: 'accepted' }],
      })
    )
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  const result = await serverClient.passkey.getToken({
    authSession: 'auth_session_challenge_123',
    credential: fakePasskeyCredential,
  });

  expect(result.authorizationDetails).toEqual([{ type: 'accepted' }]);
});

test('passkey.getToken - should forward audience and organization to the grant', async () => {
  let capturedAudience: string | null = null;
  let capturedOrganization: string | null = null;
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      // Passkey grant sends application/json (see note on the default handler).
      const info = (request.headers.get('content-type') ?? '').includes('application/json')
        ? new Map(Object.entries((await request.json()) as Record<string, unknown>))
        : await request.formData();
      capturedAudience = info.get('audience')?.toString() ?? null;
      capturedOrganization = info.get('organization')?.toString() ?? null;
      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>', undefined, { org_id: 'org_123' }),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  await serverClient.passkey.getToken({
    authSession: 'auth_session_challenge_123',
    credential: fakePasskeyCredential,
    audience: 'https://api.example.com',
    organization: 'org_123',
  });

  expect(capturedAudience).toBe('https://api.example.com');
  expect(capturedOrganization).toBe('org_123');
});

test('passkey.register - should call the domain resolver with storeOptions (resolver mode)', async () => {
  const domainResolver = vi.fn().mockResolvedValue(domain);
  const serverClient = new ServerClient({
    domain: domainResolver,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  const storeOptions = { request: { headers: { host: 'example.test' } } };

  await serverClient.passkey.register({ email: 'jane@example.com', name: 'Jane' }, storeOptions);

  expect(domainResolver).toHaveBeenCalledWith(storeOptions);
});

// `/passkey/register` and `/passkey/challenge` accept `client_secret` as their only
// client credential, so `ServerClient` has to forward the configured secret for a
// confidential client to authenticate at all. These tests assert the request body on
// the wire, which is the layer the original bug lived in: the options were forwarded
// correctly but the credential never reached the body.
describe('passkey (client authentication)', () => {
  const newServerClient = (extra?: Record<string, unknown>) =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
      ...extra,
    });

  // Captures the request body and URL for both passkey challenge endpoints.
  const capture = (endpoint: 'register' | 'challenge') => {
    const captured: { body?: Record<string, unknown>; url?: string } = {};
    server.use(
      http.post(`https://${domain}/passkey/${endpoint}`, async ({ request }) => {
        captured.url = request.url;
        captured.body = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          auth_session: 'auth_session_123',
          authn_params_public_key: { challenge: 'challenge', rpId: domain },
        });
      })
    );
    return captured;
  };

  test.each(['challenge', 'register'] as const)(
    '%s - sends client_secret for a confidential client',
    async (endpoint) => {
      const captured = capture(endpoint);

      const client = newServerClient({ clientSecret: '<client_secret>' });
      await (endpoint === 'register'
        ? client.passkey.register({ email: 'jane@example.com' })
        : client.passkey.challenge());

      expect(captured.body!.client_id).toBe('<client_id>');
      expect(captured.body!.client_secret).toBe('<client_secret>');
    }
  );

  test.each(['challenge', 'register'] as const)(
    '%s - sends client_id only for a public client',
    async (endpoint) => {
      const captured = capture(endpoint);

      const client = newServerClient();
      await (endpoint === 'register'
        ? client.passkey.register({ email: 'jane@example.com' })
        : client.passkey.challenge());

      expect(captured.body!.client_id).toBe('<client_id>');
      expect('client_secret' in captured.body!).toBe(false);
    }
  );

  // Auth0 rejects a request carrying both a certificate and a body credential, so
  // `useMtls` wins over a co-configured `clientSecret`.
  test.each(['challenge', 'register'] as const)(
    '%s - omits client_secret when mTLS is enabled',
    async (endpoint) => {
      const captured = capture(endpoint);

      const client = newServerClient({
        clientSecret: '<client_secret>',
        useMtls: true,
        customFetch: fetch,
      });
      await (endpoint === 'register'
        ? client.passkey.register({ email: 'jane@example.com' })
        : client.passkey.challenge());

      expect(captured.body!.client_id).toBe('<client_id>');
      expect('client_secret' in captured.body!).toBe(false);
    }
  );

  // These two endpoints are not served on the mTLS endpoint aliases, so the request
  // must go to the regular host even when mTLS is configured.
  test('challenge - uses the regular host, not the mTLS alias, under mTLS', async () => {
    const captured = capture('challenge');

    await newServerClient({ useMtls: true, customFetch: fetch }).passkey.challenge();

    expect(captured.url).toBe(`https://${domain}/passkey/challenge`);
    expect(captured.url).not.toContain('mtls.');
  });

  // A private key JWT is not accepted here, so no credential is sent and Auth0's
  // rejection is surfaced unchanged rather than pre-empted by the SDK.
  test('challenge - sends no credential for a private_key_jwt-only client', async () => {
    const captured = capture('challenge');

    await newServerClient({
      clientAssertionSigningKey: '<client_assertion_signing_key>',
    }).passkey.challenge();

    expect(captured.body!.client_id).toBe('<client_id>');
    expect('client_secret' in captured.body!).toBe(false);
    expect('client_assertion' in captured.body!).toBe(false);
  });

  // Resolver (multi-tenant) mode builds a per-call AuthClient, so the credential has
  // to survive that path too.
  test('challenge - forwards client_secret in resolver mode', async () => {
    const captured = capture('challenge');

    const client = newServerClient({
      domain: async () => domain,
      clientSecret: '<client_secret>',
    });
    await client.passkey.challenge(undefined, { request: { headers: { host: 'example.test' } } });

    expect(captured.body!.client_secret).toBe('<client_secret>');
  });
});

describe('passwordless (session layer)', () => {
  const PASSWORDLESS_GRANT = 'http://auth0.com/oauth/grant-type/passwordless/otp';
  const startUrl = `https://${domain}/passwordless/start`;

  let lastStartBody: Record<string, unknown> | null;
  let lastOtpForm: URLSearchParams | null;
  let startCount: number;

  const newServerClient = (extra?: Record<string, unknown>) =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
      ...extra,
    });

  // Capture /passwordless/start request bodies.
  const captureStart = (status = 200) =>
    server.use(
      http.post(startUrl, async ({ request }) => {
        startCount += 1;
        lastStartBody = (await request.json()) as Record<string, unknown>;
        return status === 204 ? new HttpResponse(null, { status: 204 }) : HttpResponse.json({}, { status });
      })
    );

  // Capture the OTP grant form posted to the token endpoint.
  const captureOtp = (respond?: (form: URLSearchParams) => Response | Promise<Response>) =>
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const form = new URLSearchParams(await request.text());
        if (form.get('grant_type') === PASSWORDLESS_GRANT) {
          lastOtpForm = form;
          if (respond) {
            return respond(form);
          }
          return HttpResponse.json({
            access_token: accessToken,
            id_token: await generateToken(domain, 'user_123', '<client_id>'),
            expires_in: 86400,
            token_type: 'Bearer',
            scope: form.get('scope') ?? '<scope>',
          });
        }
        return HttpResponse.json({ access_token: accessToken, expires_in: 60, token_type: 'Bearer' });
      })
    );

  beforeEach(() => {
    lastStartBody = null;
    lastOtpForm = null;
    startCount = 0;
  });

  test('FT-1: startPasswordless email delegates to token layer (stateless)', async () => {
    captureStart();
    await newServerClient().startPasswordless({ connection: 'email', email: 'user@example.com', send: 'code' });

    expect(startCount).toBe(1);
    expect(lastStartBody).toMatchObject({ email: 'user@example.com', send: 'code', connection: 'email' });
  });

  test('FT-2: startPasswordless email defaults to code when send omitted', async () => {
    captureStart();
    await newServerClient().startPasswordless({ connection: 'email', email: 'user@example.com' });

    expect(lastStartBody).toMatchObject({ email: 'user@example.com', send: 'code', connection: 'email' });
    expect(lastStartBody!).not.toHaveProperty('authParams');
  });

  test('FT-3: startPasswordless sms delegates; no delivery_method', async () => {
    captureStart();
    await newServerClient().startPasswordless({ connection: 'sms', phoneNumber: '+14155550100' });

    expect(lastStartBody).toMatchObject({ phone_number: '+14155550100', connection: 'sms' });
    expect(lastStartBody!).not.toHaveProperty('delivery_method');
  });

  test('FT-4: completePasswordless email exchanges OTP and persists session', async () => {
    captureOtp();
    const serverClient = newServerClient();

    await serverClient.completePasswordless({
      connection: 'email',
      email: 'user@example.com',
      verificationCode: '123456',
      authorizationParams: { scope: 'openid profile' },
    });

    expect(lastOtpForm!.get('grant_type')).toBe(PASSWORDLESS_GRANT);
    expect(lastOtpForm!.get('username')).toBe('user@example.com');
    expect(lastOtpForm!.get('otp')).toBe('123456');
    expect(lastOtpForm!.get('realm')).toBe('email');
    expect(lastOtpForm!.get('scope')).toContain('openid');
    expect((await serverClient.getAccessToken()).accessToken).toBe(accessToken);
  });

  test('FT-5: session retrievable after login', async () => {
    captureOtp();
    const serverClient = newServerClient();

    await serverClient.completePasswordless({ connection: 'email', email: 'user@example.com', verificationCode: '123456' });

    expect(await serverClient.getUser()).toBeDefined();
    expect((await serverClient.getAccessToken()).accessToken).toBe(accessToken);
  });

  test('FT-6: ensureOpenId injects openid when caller scope omits it', async () => {
    captureOtp();
    await newServerClient().completePasswordless({
      connection: 'email',
      email: 'user@example.com',
      verificationCode: '123456',
      authorizationParams: { scope: 'profile email' },
    });

    const scope = lastOtpForm!.get('scope')!;
    expect(scope.split(' ')).toContain('openid');
  });

  test('FT-7: mfa_required propagates from token layer, narrowable via isMfaRequiredError', async () => {
    captureOtp(() =>
      HttpResponse.json(
        { error: 'mfa_required', error_description: 'MFA required', mfa_token: 'mt' },
        { status: 403 }
      )
    );

    const error = await newServerClient()
      .completePasswordless({ connection: 'email', email: 'user@example.com', verificationCode: '123456' })
      .catch((e) => e);

    expect(error).toBeInstanceOf(Auth0AuthJs.PasswordlessVerifyError);
    expect(Auth0AuthJs.isMfaRequiredError(error)).toBe(true);
    if (Auth0AuthJs.isMfaRequiredError(error)) {
      expect(error.cause.mfa_token).toBe('mt');
    }
  });

  test('FT-8: PasswordlessVerifyError propagates from token layer', async () => {
    captureOtp(() =>
      HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid code' }, { status: 403 })
    );

    await expect(
      newServerClient().completePasswordless({ connection: 'email', email: 'user@example.com', verificationCode: 'wrong' })
    ).rejects.toBeInstanceOf(Auth0AuthJs.PasswordlessVerifyError);
  });

  test('FT-9: completePasswordless sms exchanges + persists (realm=sms)', async () => {
    captureOtp();
    const serverClient = newServerClient();

    await serverClient.completePasswordless({ connection: 'sms', phoneNumber: '+14155550100', verificationCode: '123456' });

    expect(lastOtpForm!.get('realm')).toBe('sms');
    expect(lastOtpForm!.get('username')).toBe('+14155550100');
    expect((await serverClient.getAccessToken()).accessToken).toBe(accessToken);
  });

  test('FT-9b: startPasswordless forwards language as x-request-language header (email + sms)', async () => {
    let lastLang: string | null = null;
    server.use(
      http.post(startUrl, async ({ request }) => {
        startCount += 1;
        lastLang = request.headers.get('x-request-language');
        lastStartBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({}, { status: 200 });
      })
    );

    await newServerClient().startPasswordless({ connection: 'email', email: 'user@example.com', language: 'fr-CA' });
    expect(lastLang).toBe('fr-CA');

    await newServerClient().startPasswordless({ connection: 'sms', phoneNumber: '+14155550100', language: 'pt-BR' });
    expect(lastLang).toBe('pt-BR');
  });

  test('FT-10: resolver mode routes to resolved domain for start + login', async () => {
    captureStart();
    captureOtp();
    const domainResolver = vi.fn().mockResolvedValue(domain);
    const serverClient = newServerClient({ domain: domainResolver });

    await serverClient.startPasswordless({ connection: 'email', email: 'user@example.com' }, { ctx: 1 } as never);
    await serverClient.completePasswordless(
      { connection: 'email', email: 'user@example.com', verificationCode: '123456' },
      { ctx: 1 } as never
    );

    expect(domainResolver).toHaveBeenCalled();
    expect(startCount).toBe(1);
    expect(lastOtpForm!.get('realm')).toBe('email');
  });

  test('FT-10b: resolver throwing propagates (no silent session write)', async () => {
    const domainResolver = vi.fn().mockRejectedValue(new Error('resolver boom'));
    const serverClient = newServerClient({ domain: domainResolver });

    await expect(
      serverClient.completePasswordless(
        { connection: 'email', email: 'user@example.com', verificationCode: '123456' },
        { ctx: 1 } as never
      )
    ).rejects.toThrow('resolver boom');
  });

  // Capture the authorization_code grant posted to the token endpoint (magic-link completion).
  let lastCodeForm: URLSearchParams | null = null;
  const captureCodeGrant = (respond?: (form: URLSearchParams) => Response | Promise<Response>) =>
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const form = new URLSearchParams(await request.text());
        lastCodeForm = form;
        if (respond) {
          return respond(form);
        }
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 86400,
          token_type: 'Bearer',
          scope: form.get('scope') ?? '<scope>',
        });
      })
    );

  const mockStores = () => {
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const stateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    stateStore.get.mockResolvedValue(undefined);
    return { transactionStore, stateStore };
  };

  const newDpopKeyPair = async () =>
    (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])) as CryptoKeyPair;

  const decodeProof = (proof: string | null) =>
    JSON.parse(Buffer.from(proof!.split('.')[1]!, 'base64url').toString()) as Record<string, unknown>;

  test.each([
    {
      name: 'email',
      run: (client: ServerClient, dpopKeyPair: CryptoKeyPair) =>
        client.completePasswordless(
          { connection: 'email', email: 'user@example.com', verificationCode: '123456' },
          undefined,
          { dpopKeyPair }
        ),
    },
    {
      name: 'sms',
      run: (client: ServerClient, dpopKeyPair: CryptoKeyPair) =>
        client.completePasswordless(
          { connection: 'sms', phoneNumber: '+14155550100', verificationCode: '123456' },
          undefined,
          { dpopKeyPair }
        ),
    },
    {
      name: 'email with fullResponse',
      run: (client: ServerClient, dpopKeyPair: CryptoKeyPair) =>
        client.completePasswordless(
          { connection: 'email', email: 'user@example.com', verificationCode: '123456', fullResponse: true },
          undefined,
          { dpopKeyPair }
        ),
    },
    {
      name: 'sms with fullResponse',
      run: (client: ServerClient, dpopKeyPair: CryptoKeyPair) =>
        client.completePasswordless(
          { connection: 'sms', phoneNumber: '+14155550100', verificationCode: '123456', fullResponse: true },
          undefined,
          { dpopKeyPair }
        ),
    },
  ])('FT-10c: completePasswordless ($name) sends a DPoP proof with the code when dpopKeyPair is given', async ({ run }) => {
    const proofs: (string | null)[] = [];
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        proofs.push(request.headers.get('dpop'));
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 86400,
          token_type: 'DPoP',
        });
      })
    );

    await run(newServerClient(), await newDpopKeyPair());

    expect(proofs).toHaveLength(1);
    expect(decodeProof(proofs[0]!)).toMatchObject({ htm: 'POST', htu: mockOpenIdConfiguration.token_endpoint });
  });

  test('FT-10d: getUserInfo sends a DPoP proof', async () => {
    let proof: string | null = null;
    let authorization: string | null = null;
    server.use(
      http.get(mockOpenIdConfiguration.userinfo_endpoint, ({ request }) => {
        proof = request.headers.get('dpop');
        authorization = request.headers.get('authorization');
        return HttpResponse.json({ sub: 'user_123' });
      })
    );

    await newServerClient().getUserInfo({ accessToken: '<a_user_access_token>' }, undefined, {
      dpopKeyPair: await newDpopKeyPair(),
    });

    expect(proof).not.toBeNull();
    expect(decodeProof(proof)).toMatchObject({
      htm: 'GET',
      htu: mockOpenIdConfiguration.userinfo_endpoint,
      ath: expect.any(String),
    });
    expect(authorization).toMatch(/^DPoP /);
  });

  test.each([120, -120])('FT-10d2: clockSkew %s shifts the iat of the DPoP proof', async (clockSkew) => {
    let proof: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        proof = request.headers.get('dpop');
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 86400,
          token_type: 'DPoP',
        });
      })
    );

    const now = Math.floor(Date.now() / 1000);
    await newServerClient({ clockSkew }).completePasswordless(
      { connection: 'email', email: 'jane@example.com', verificationCode: '123456' },
      undefined,
      { dpopKeyPair: await newDpopKeyPair() }
    );

    const iat = decodeProof(proof).iat as number;
    expect(Math.abs(iat - (now + clockSkew))).toBeLessThanOrEqual(2);
  });

  test.each([
    { clockSkew: NaN },
    { clockSkew: Infinity },
    { clockTolerance: -1 },
    { clockTolerance: NaN },
  ])('rejects %o at construction, in both domain modes', (extra) => {
    expect(() => newServerClient(extra)).toThrow(InvalidConfigurationError);
    expect(() => newServerClient({ ...extra, domain: () => Promise.resolve(domain) })).toThrow(
      InvalidConfigurationError
    );
  });

  test.each([{ fullResponse: false }, { fullResponse: true }])(
    'FT-10e: getAccessToken refresh sends a DPoP proof (fullResponse: $fullResponse)',
    async ({ fullResponse }) => {
      const proofs: (string | null)[] = [];
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, ({ request }) => {
          proofs.push(request.headers.get('dpop'));
          return HttpResponse.json({
            access_token: 'refreshed-token',
            expires_in: 86400,
            token_type: 'DPoP',
            scope: '<scope>',
          });
        })
      );
      const { transactionStore, stateStore } = mockStores();
      // An expired token set for the requested audience forces the refresh-token path.
      stateStore.get.mockResolvedValue({
        user: { sub: 'user_123' },
        refreshToken: 'refresh-token-123',
        tokenSets: [
          {
            audience: 'api',
            accessToken: 'old-token',
            expiresAt: Math.floor(Date.now() / 1000) - 3600,
            scope: '<scope>',
          },
        ],
        domain,
        internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
      });

      await newServerClient({ transactionStore, stateStore }).getAccessToken(
        { audience: 'api', ...(fullResponse && { fullResponse: true as const }) },
        undefined,
        { dpopKeyPair: await newDpopKeyPair() }
      );

      expect(proofs).toHaveLength(1);
      expect(decodeProof(proofs[0]!)).toMatchObject({ htm: 'POST', htu: mockOpenIdConfiguration.token_endpoint });
    }
  );

  test('FT-11: startPasswordless link sends link + persists state, no codeVerifier', async () => {
    captureStart();
    const { transactionStore, stateStore } = mockStores();
    const serverClient = newServerClient({ transactionStore, stateStore });

    await serverClient.startPasswordless({
      connection: 'email',
      send: 'link',
      email: 'user@example.com',
      redirectUri: 'https://app.example.com/auth/callback',
      scope: 'profile',
    });

    expect(lastStartBody!.send).toBe('link');
    const authParams = lastStartBody!.authParams as Record<string, unknown>;
    expect(authParams.redirect_uri).toBe('https://app.example.com/auth/callback');
    expect(authParams.response_type).toBe('code');
    expect((authParams.scope as string).split(' ')).toContain('openid');
    expect(authParams.state).toBeTruthy();

    expect(transactionStore.set).toHaveBeenCalledTimes(1);
    const persisted = transactionStore.set.mock.calls[0]![1];
    expect(persisted.state).toBe(authParams.state);
    expect(persisted.scope).toBe(authParams.scope);
    expect(persisted).not.toHaveProperty('codeVerifier');
  });

  test('FT-12: completePasswordlessMagicLink validates state, exchanges (no PKCE), persists', async () => {
    captureCodeGrant();
    const { transactionStore, stateStore } = mockStores();
    transactionStore.get.mockResolvedValue({ state: 's1', domain });
    const serverClient = newServerClient({ transactionStore, stateStore });

    const result = await serverClient.completePasswordlessMagicLink(
      new URL(`https://${domain}/cb?code=123&state=s1`)
    );

    expect(lastCodeForm!.get('grant_type')).toBe('authorization_code');
    expect(lastCodeForm!.has('code_verifier')).toBe(false);
    expect(stateStore.set).toHaveBeenCalledTimes(1);
    expect(transactionStore.delete).toHaveBeenCalledTimes(1);
    expect(result).toBeDefined();
  });

  test('completePasswordlessMagicLink saves the transaction scope with the token', async () => {
    captureCodeGrant();
    const { transactionStore, stateStore } = mockStores();
    transactionStore.get.mockResolvedValue({ state: 's1', domain, scope: 'openid profile offline_access read:orders' });
    const serverClient = newServerClient({ transactionStore, stateStore });

    await serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=s1`));

    expect(stateStore.set.mock.calls[0]![1].tokenSets).toEqual([
      expect.objectContaining({ requestedScope: 'openid profile offline_access read:orders' }),
    ]);
  });

  describe('session-expiry ceiling at login', () => {
    const idTokenWithSessionExpiry = async (offsetSeconds: number) => {
      const iat = Math.floor(Date.now() / 1000);
      return {
        iat,
        sessionExpiry: iat + offsetSeconds,
        idToken: await generateToken(domain, 'user_123', '<client_id>', undefined, {
          iat,
          session_expiry: iat + offsetSeconds,
        }),
      };
    };

    const tokenResponse = (idToken: string) =>
      HttpResponse.json({
        access_token: accessToken,
        id_token: idToken,
        expires_in: 86400,
        token_type: 'Bearer',
        scope: 'openid',
      });

    test('completePasswordless stamps sessionExpiresAt when the tenant configures a policy', async () => {
      const { sessionExpiry, idToken } = await idTokenWithSessionExpiry(3600);
      captureOtp(() => tokenResponse(idToken));
      const { transactionStore, stateStore } = mockStores();

      await newServerClient({ transactionStore, stateStore }).completePasswordless({
        connection: 'email',
        email: 'user@example.com',
        verificationCode: '123456',
      });

      const persisted = stateStore.set.mock.calls[0]![1] as StateData;
      expect(persisted.sessionExpiresAt).toBe(sessionExpiry);
    });

    test('completePasswordless throws SessionExpiredError and persists nothing when already past at login', async () => {
      const { idToken } = await idTokenWithSessionExpiry(0);
      captureOtp(() => tokenResponse(idToken));
      const { transactionStore, stateStore } = mockStores();

      await expect(
        newServerClient({ transactionStore, stateStore }).completePasswordless({
          connection: 'email',
          email: 'user@example.com',
          verificationCode: '123456',
        })
      ).rejects.toBeInstanceOf(SessionExpiredError);

      expect(stateStore.set).not.toHaveBeenCalled();
    });

    test('completePasswordlessMagicLink stamps sessionExpiresAt when the tenant configures a policy', async () => {
      const { sessionExpiry, idToken } = await idTokenWithSessionExpiry(3600);
      captureCodeGrant(() => tokenResponse(idToken));
      const { transactionStore, stateStore } = mockStores();
      transactionStore.get.mockResolvedValue({ state: 's1', domain });

      await newServerClient({ transactionStore, stateStore }).completePasswordlessMagicLink(
        new URL(`https://${domain}/cb?code=123&state=s1`)
      );

      const persisted = stateStore.set.mock.calls[0]![1] as StateData;
      expect(persisted.sessionExpiresAt).toBe(sessionExpiry);
    });

    test('completePasswordlessMagicLink throws SessionExpiredError and persists nothing when already past at login', async () => {
      const { idToken } = await idTokenWithSessionExpiry(0);
      captureCodeGrant(() => tokenResponse(idToken));
      const { transactionStore, stateStore } = mockStores();
      transactionStore.get.mockResolvedValue({ state: 's1', domain });

      await expect(
        newServerClient({ transactionStore, stateStore }).completePasswordlessMagicLink(
          new URL(`https://${domain}/cb?code=123&state=s1`)
        )
      ).rejects.toBeInstanceOf(SessionExpiredError);

      expect(stateStore.set).not.toHaveBeenCalled();
    });

    test('completePasswordlessMagicLink deletes the spent transaction even when the session is already past at login', async () => {
      const { idToken } = await idTokenWithSessionExpiry(0);
      captureCodeGrant(() => tokenResponse(idToken));
      const { transactionStore, stateStore } = mockStores();
      transactionStore.get.mockResolvedValue({ state: 's1', domain });

      await expect(
        newServerClient({ transactionStore, stateStore }).completePasswordlessMagicLink(
          new URL(`https://${domain}/cb?code=123&state=s1`)
        )
      ).rejects.toBeInstanceOf(SessionExpiredError);

      expect(transactionStore.delete).toHaveBeenCalledTimes(1);
    });

    test('completePasswordlessMagicLink still completes the login when the transaction store fails to delete', async () => {
      const { sessionExpiry, idToken } = await idTokenWithSessionExpiry(3600);
      captureCodeGrant(() => tokenResponse(idToken));
      const { transactionStore, stateStore } = mockStores();
      transactionStore.get.mockResolvedValue({ state: 's1', domain });
      transactionStore.delete.mockRejectedValue(new Error('transaction store is down'));

      await expect(
        newServerClient({ transactionStore, stateStore }).completePasswordlessMagicLink(
          new URL(`https://${domain}/cb?code=123&state=s1`)
        )
      ).resolves.toBeDefined();

      expect(transactionStore.delete).toHaveBeenCalledTimes(1);
      const persisted = stateStore.set.mock.calls[0]![1] as StateData;
      expect(persisted.sessionExpiresAt).toBe(sessionExpiry);
    });
  });

  test('FT-13: completePasswordlessMagicLink throws MissingTransactionError when no transaction', async () => {
    const { transactionStore, stateStore } = mockStores();
    transactionStore.get.mockResolvedValue(undefined);
    const serverClient = newServerClient({ transactionStore, stateStore });

    await expect(
      serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=s1`))
    ).rejects.toBeInstanceOf(MissingTransactionError);
  });

  test('FT-14: state mismatch throws PasswordlessVerifyError, no exchange, no delete', async () => {
    let exchangeCalled = false;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        exchangeCalled = true;
        return HttpResponse.json({ access_token: accessToken, expires_in: 60, token_type: 'Bearer' });
      })
    );
    const { transactionStore, stateStore } = mockStores();
    transactionStore.get.mockResolvedValue({ state: 's1', domain });
    const serverClient = newServerClient({ transactionStore, stateStore });

    await expect(
      serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=tampered`))
    ).rejects.toBeInstanceOf(Auth0AuthJs.PasswordlessVerifyError);
    expect(exchangeCalled).toBe(false);
    expect(transactionStore.delete).not.toHaveBeenCalled();
  });

  test('FT-15: absent state on callback throws PasswordlessVerifyError', async () => {
    const { transactionStore, stateStore } = mockStores();
    transactionStore.get.mockResolvedValue({ state: 's1', domain });
    const serverClient = newServerClient({ transactionStore, stateStore });

    await expect(
      serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123`))
    ).rejects.toBeInstanceOf(Auth0AuthJs.PasswordlessVerifyError);
  });

  test('FT-15b: non-string state in transaction throws PasswordlessVerifyError, no exchange', async () => {
    let exchangeCalled = false;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        exchangeCalled = true;
        return HttpResponse.json({ access_token: accessToken, expires_in: 60, token_type: 'Bearer' });
      })
    );
    const { transactionStore, stateStore } = mockStores();
    // A custom store could persist a non-string state; the type guard must reject it.
    transactionStore.get.mockResolvedValue({ state: 12345 as unknown as string, domain });
    const serverClient = newServerClient({ transactionStore, stateStore });

    await expect(
      serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=12345`))
    ).rejects.toBeInstanceOf(Auth0AuthJs.PasswordlessVerifyError);
    expect(exchangeCalled).toBe(false);
    expect(transactionStore.delete).not.toHaveBeenCalled();
  });

  test('FT-15c: startPasswordless link throws PasswordlessStartError on empty redirectUri', async () => {
    captureStart();
    await expect(
      newServerClient().startPasswordless({
        connection: 'email',
        send: 'link',
        email: 'user@example.com',
        redirectUri: '',
      })
    ).rejects.toBeInstanceOf(Auth0AuthJs.PasswordlessStartError);
    expect(startCount).toBe(0);
  });

  test('FT-16: magic-link flows resolve domain in resolver mode', async () => {
    captureStart();
    captureCodeGrant();
    const domainResolver = vi.fn().mockResolvedValue(domain);
    const { transactionStore, stateStore } = mockStores();
    transactionStore.get.mockResolvedValue({ state: 's1', domain });
    const serverClient = newServerClient({ domain: domainResolver, transactionStore, stateStore });

    await serverClient.startPasswordless(
      { connection: 'email', send: 'link', email: 'user@example.com', redirectUri: 'https://app/cb' },
      { ctx: 1 } as never
    );
    await serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=s1`), {
      ctx: 1,
    } as never);

    expect(domainResolver).toHaveBeenCalled();
  });

  // A transaction store backed by a Map, so the identifier each call uses decides what it reads.
  const mapTransactionStore = () => {
    const entries = new Map<string, Record<string, unknown>>();
    return {
      entries,
      get: vi.fn(async (id: string) => entries.get(id)),
      set: vi.fn(async (id: string, value: Record<string, unknown>) => {
        entries.set(id, value);
      }),
      delete: vi.fn(async (id: string) => {
        entries.delete(id);
      }),
    };
  };

  const startMagicLink = async (serverClient: ServerClient) => {
    await serverClient.startPasswordless({
      connection: 'email',
      send: 'link',
      email: 'user@example.com',
      redirectUri: 'https://app.example.com/auth/callback',
    });
    return (lastStartBody!.authParams as Record<string, unknown>).state as string;
  };

  test('with enableParallelTransactions, concurrent magic links get their own state-scoped transactions', async () => {
    captureStart();
    captureCodeGrant();
    const transactionStore = mapTransactionStore();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ enableParallelTransactions: true, transactionStore, stateStore });

    const state1 = await startMagicLink(serverClient);
    const state2 = await startMagicLink(serverClient);

    expect(state1).not.toBe(state2);
    expect([...transactionStore.entries.keys()]).toEqual([`__a0_tx${state1}`, `__a0_tx${state2}`]);

    // The first link completes with its own state and deletes only its own transaction.
    await serverClient.completePasswordlessMagicLink(
      new URL(`https://${domain}/cb?code=123&state=${state1}`)
    );
    expect(transactionStore.delete).toHaveBeenCalledWith(`__a0_tx${state1}`, undefined);
    expect([...transactionStore.entries.keys()]).toEqual([`__a0_tx${state2}`]);

    // The second link is unaffected by the first and still completes.
    await serverClient.completePasswordlessMagicLink(
      new URL(`https://${domain}/cb?code=123&state=${state2}`)
    );
    expect(transactionStore.entries.size).toBe(0);
  });

  test('with enableParallelTransactions, an unknown callback state throws MissingTransactionError', async () => {
    captureStart();
    const transactionStore = mapTransactionStore();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ enableParallelTransactions: true, transactionStore, stateStore });

    const state = await startMagicLink(serverClient);
    const unknownState = crypto.randomUUID();

    await expect(
      serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=${unknownState}`))
    ).rejects.toBeInstanceOf(MissingTransactionError);
    expect(transactionStore.get).toHaveBeenCalledWith(`__a0_tx${unknownState}`, undefined);
    expect(transactionStore.delete).not.toHaveBeenCalled();
    expect([...transactionStore.entries.keys()]).toEqual([`__a0_tx${state}`]);
  });

  test('without enableParallelTransactions, the magic link uses the fixed transaction identifier', async () => {
    captureStart();
    captureCodeGrant();
    const transactionStore = mapTransactionStore();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ transactionStore, stateStore });

    const state = await startMagicLink(serverClient);
    await serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=${state}`));

    expect(transactionStore.set).toHaveBeenCalledWith('__a0_tx', expect.anything(), false, undefined);
    expect(transactionStore.get).toHaveBeenCalledWith('__a0_tx', undefined);
    expect(transactionStore.delete).toHaveBeenCalledWith('__a0_tx', undefined);
  });

  test('with enableParallelTransactions, a magic link and an interactive login resolve their own transactions', async () => {
    captureStart();
    captureCodeGrant();
    const transactionStore = mapTransactionStore();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({
      enableParallelTransactions: true,
      transactionStore,
      stateStore,
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

    const magicLinkState = await startMagicLink(serverClient);
    const loginUrl = await serverClient.startInteractiveLogin();
    const loginState = loginUrl.searchParams.get('state')!;

    expect([...transactionStore.entries.keys()]).toEqual([`__a0_tx${magicLinkState}`, `__a0_tx${loginState}`]);

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}/cb?code=123&state=${loginState}`));
    expect([...transactionStore.entries.keys()]).toEqual([`__a0_tx${magicLinkState}`]);

    await serverClient.completePasswordlessMagicLink(
      new URL(`https://${domain}/cb?code=123&state=${magicLinkState}`)
    );
    expect(transactionStore.entries.size).toBe(0);
  });

  test('with enableParallelTransactions turned on, a magic link sent before still completes, and only with its own state', async () => {
    captureStart();
    captureCodeGrant();
    const transactionStore = mapTransactionStore();
    const { stateStore } = mockStores();
    const before = newServerClient({ transactionStore, stateStore });
    const after = newServerClient({ enableParallelTransactions: true, transactionStore, stateStore });

    const state = await startMagicLink(before);
    expect([...transactionStore.entries.keys()]).toEqual(['__a0_tx']);

    // Another state does not use, or clean up, the transaction under the fixed identifier.
    await expect(
      after.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=${crypto.randomUUID()}`))
    ).rejects.toBeInstanceOf(MissingTransactionError);
    expect([...transactionStore.entries.keys()]).toEqual(['__a0_tx']);

    await after.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=${state}`));
    expect(transactionStore.entries.size).toBe(0);
  });

  test('with enableParallelTransactions, magic-link and login transactions carry an expiresAt', async () => {
    captureStart();
    const transactionStore = mapTransactionStore();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({
      enableParallelTransactions: true,
      transactionStore,
      stateStore,
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });
    const now = Math.floor(Date.now() / 1000);

    await startMagicLink(serverClient);
    await serverClient.startInteractiveLogin();

    expect(transactionStore.entries.size).toBe(2);
    for (const entry of transactionStore.entries.values()) {
      expect(entry.expiresAt).toBeGreaterThanOrEqual(now + 3600);
      expect(entry.expiresAt).toBeLessThanOrEqual(now + 3601);
    }
  });

  test.each([
    ['deletes its transaction with enableParallelTransactions', true, 0],
    ['leaves its transaction without it, as before', false, 1],
  ])('a failed magic-link code exchange %s', async (_, enableParallelTransactions, remaining) => {
    captureStart();
    captureCodeGrant(() => HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid code' }, { status: 403 }));
    const transactionStore = mapTransactionStore();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ enableParallelTransactions, transactionStore, stateStore });

    const state = await startMagicLink(serverClient);
    await expect(
      serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=${state}`))
    ).rejects.toThrow();

    expect(transactionStore.entries.size).toBe(remaining);
  });

  test('FT-17: startPasswordless link ensures openid even when scope omits it', async () => {
    captureStart();
    const { transactionStore, stateStore } = mockStores();
    const serverClient = newServerClient({ transactionStore, stateStore });

    await serverClient.startPasswordless({
      connection: 'email',
      send: 'link',
      email: 'user@example.com',
      redirectUri: 'https://app/cb',
      scope: 'profile email',
    });

    const authParams = lastStartBody!.authParams as Record<string, unknown>;
    expect((authParams.scope as string).split(' ')).toContain('openid');
  });

  test('FT-18: completeInteractiveLogin still completes a PKCE transaction (regression)', async () => {
    captureCodeGrant();
    const { transactionStore, stateStore } = mockStores();
    // Interactive transaction: carries a codeVerifier (the field stayed required at runtime).
    transactionStore.get.mockResolvedValue({ codeVerifier: '<code_verifier>', domain });
    const serverClient = newServerClient({ transactionStore, stateStore });

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    // PKCE path unchanged by the optional-codeVerifier widening: verifier sent on the wire.
    expect(lastCodeForm!.get('code_verifier')).toBe('<code_verifier>');
    expect(stateStore.set).toHaveBeenCalledTimes(1);
    expect(transactionStore.delete).toHaveBeenCalledTimes(1);
  });
});

// ─── IPSIE session_expiry enforcement (rebased onto main) ───

test('completeInteractiveLogin - throws SessionExpiredError and persists nothing when session_expiry is at or before iat (lockout guard)', async () => {
  const iat = Math.floor(Date.now() / 1000);
  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  mockTransactionStore.get.mockResolvedValue({
    codeVerifier: '<code_verifier>',
    domain,
  });
  mockStateStore.get.mockResolvedValue(undefined);

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: mockTransactionStore,
    stateStore: mockStateStore,
  });

  const tokenResponse = new TokenResponse(
    accessToken,
    iat + 500,
    '<id_token>',
    '<refresh_token>',
    '<scope>',
    asIdTokenClaims({
      sub: 'user_123',
      iat,
      exp: iat + 500,
      session_expiry: iat, // Already expired at login (session_expiry <= iat)
    })
  );

  const getTokenByCodeSpy = vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(tokenResponse);

  try {
    await expect(
      serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))
    ).rejects.toBeInstanceOf(SessionExpiredError);

    // State must NOT be persisted when lockout guard triggers
    expect(mockStateStore.set).not.toHaveBeenCalled();
    // The spent transaction must still be cleaned up even though the lockout threw
    expect(mockTransactionStore.delete).toHaveBeenCalled();
  } finally {
    getTokenByCodeSpy.mockRestore();
  }
});

test('loginBackchannel - throws SessionExpiredError and persists nothing when session_expiry is already past at login', async () => {
  const iat = Math.floor(Date.now() / 1000);
  // The token endpoint returns an ID token whose session_expiry is at iat → born expired.
  const bornExpiredIdToken = await generateToken(domain, 'user_123', '<client_id>', undefined, {
    iat,
    session_expiry: iat,
  });

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async () => {
      return HttpResponse.json({
        access_token: accessToken,
        id_token: bornExpiredIdToken,
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  await expect(
    serverClient.loginBackchannel({ loginHint: { sub: '<sub>' }, bindingMessage: '<binding_message>' })
  ).rejects.toBeInstanceOf(SessionExpiredError);

  // A born-expired session must not be persisted.
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('getSession - returns undefined and deletes the session once the session_expiry ceiling is reached', async () => {
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    sessionExpiresAt: Math.floor(Date.now() / 1000) - 60, // already past
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const session = await serverClient.getSession();

  expect(session).toBeUndefined();
  expect(mockStateStore.delete).toHaveBeenCalled();
});

test('getSession - returns the session (including sessionExpiresAt) when the ceiling is in the future', async () => {
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const future = Math.floor(Date.now() / 1000) + 3600;
  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    sessionExpiresAt: future,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const session = await serverClient.getSession();

  expect(session).toBeDefined();
  expect(session!.sessionExpiresAt).toBe(future);
  expect(mockStateStore.delete).not.toHaveBeenCalled();
});

test('getSession - a session without sessionExpiresAt is returned unchanged (non-breaking)', async () => {
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const session = await serverClient.getSession();

  expect(session).toBeDefined();
  expect(mockStateStore.delete).not.toHaveBeenCalled();
});

test('getUser - returns undefined and deletes the session once the ceiling is reached', async () => {
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    sessionExpiresAt: Math.floor(Date.now() / 1000) - 60,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const user = await serverClient.getUser();

  expect(user).toBeUndefined();
  expect(mockStateStore.delete).toHaveBeenCalled();
});

test('getAccessToken - throws SessionExpiredError and never calls the token endpoint once the ceiling is reached', async () => {
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [{ audience: 'default', accessToken: '<access_token>', expiresAt: 0, scope: '<scope>' }],
    sessionExpiresAt: Math.floor(Date.now() / 1000) - 60,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');

  try {
    await expect(serverClient.getAccessToken()).rejects.toBeInstanceOf(SessionExpiredError);
    expect(refreshSpy).not.toHaveBeenCalled();
    expect(mockStateStore.delete).toHaveBeenCalled();
  } finally {
    refreshSpy.mockRestore();
  }
});

test('getAccessToken - clears the session using the caller store options (single-arg call) when the ceiling is reached', async () => {
  // Guards the MRRT-overload integration: a single-arg getAccessToken(storeOptions) call delivers
  // the store options via the FIRST parameter, so the ceiling-breach delete must use the resolved
  // store options — not the (here undefined) second parameter — or the session is never cleared.
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient<{ marker: string }>({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [{ audience: 'default', accessToken: '<access_token>', expiresAt: 0, scope: '<scope>' }],
    sessionExpiresAt: Math.floor(Date.now() / 1000) - 60,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const callerStoreOptions = { marker: 'from-caller' };

  await expect(serverClient.getAccessToken(callerStoreOptions)).rejects.toBeInstanceOf(SessionExpiredError);
  // The delete must receive the caller's store options, not undefined.
  expect(mockStateStore.delete).toHaveBeenCalledWith('__a0_session', callerStoreOptions);
});

test('getAccessToken - still serves a valid cached token when the ceiling is in the future (regression)', async () => {
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [{ audience: 'default', accessToken: '<access_token>', expiresAt: Math.floor(Date.now() / 1000) + 500, scope: '<scope>' }],
    sessionExpiresAt: Math.floor(Date.now() / 1000) + 3600,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const result = await serverClient.getAccessToken();

  expect(result.accessToken).toBe('<access_token>');
  expect(mockStateStore.delete).not.toHaveBeenCalled();
});

test('getAccessTokenForConnection - is NOT capped by the session_expiry ceiling (connection tokens follow the upstream IdP)', async () => {
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  // A still-valid cached connection token, but the Auth0 session ceiling is already in the past.
  const validConnectionToken = {
    connection: '<connection>',
    accessToken: '<c_token>',
    expiresAt: Math.floor(Date.now() / 1000) + 500,
    scope: '<scope>',
  };
  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [validConnectionToken],
    sessionExpiresAt: Math.floor(Date.now() / 1000) - 60, // ceiling reached
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  // The ceiling must NOT short-circuit this path: the cached connection token is still served,
  // the call does not throw, and the session is not deleted.
  const result = await serverClient.getAccessTokenForConnection({ connection: '<connection>' });

  expect(result.accessToken).toBe('<c_token>');
  expect(mockStateStore.delete).not.toHaveBeenCalled();
});

test('startLinkUser - throws SessionExpiredError and never builds the link URL once the ceiling is reached', async () => {
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    sessionExpiresAt: Math.floor(Date.now() / 1000) - 60,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const buildSpy = vi.spyOn(AuthClient.prototype, 'buildLinkUserUrl');

  try {
    await expect(serverClient.startLinkUser({ connection: '<connection>', connectionScope: '<scope>' })).rejects.toBeInstanceOf(SessionExpiredError);
    expect(buildSpy).not.toHaveBeenCalled();
    expect(mockStateStore.delete).toHaveBeenCalled();
  } finally {
    buildSpy.mockRestore();
  }
});

test('startUnlinkUser - throws SessionExpiredError and never builds the unlink URL once the ceiling is reached', async () => {
  const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    sessionExpiresAt: Math.floor(Date.now() / 1000) - 60,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  mockStateStore.get.mockResolvedValue(stateData);

  const buildSpy = vi.spyOn(AuthClient.prototype, 'buildUnlinkUserUrl');

  try {
    await expect(serverClient.startUnlinkUser({ connection: '<connection>' })).rejects.toBeInstanceOf(SessionExpiredError);
    expect(buildSpy).not.toHaveBeenCalled();
    expect(mockStateStore.delete).toHaveBeenCalled();
  } finally {
    buildSpy.mockRestore();
  }
});

describe('organization support', () => {
  const newClient = (overrides?: Partial<ConstructorParameters<typeof ServerClient>[0]>) =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
      ...overrides,
    });

  // ─── startInteractiveLogin: forwarding + precedence + storage ─────────

  test('startInteractiveLogin - forwards client-level organization to the authorize url', async () => {
    const url = await newClient({ organization: 'org_default123' }).startInteractiveLogin();
    expect(url.searchParams.get('organization')).toBe('org_default123');
  });

  test('startInteractiveLogin - per-login organization overrides the client default', async () => {
    const url = await newClient({ organization: 'org_default123' }).startInteractiveLogin({
      organization: 'org_override456',
    });
    expect(url.searchParams.get('organization')).toBe('org_override456');
  });

  test('startInteractiveLogin - organization via authorizationParams still works', async () => {
    const url = await newClient().startInteractiveLogin({
      authorizationParams: { organization: 'org_viaparams' },
    });
    expect(url.searchParams.get('organization')).toBe('org_viaparams');
  });

  test('startInteractiveLogin - per-login authorizationParams organization overrides the client-level default', async () => {
    const url = await newClient({ organization: 'org_default123' }).startInteractiveLogin({
      authorizationParams: { organization: 'org_override456' },
    });
    expect(url.searchParams.get('organization')).toBe('org_override456');
  });

  test('startInteractiveLogin - per-login organization option wins over per-login authorizationParams', async () => {
    const url = await newClient().startInteractiveLogin({
      organization: 'org_option',
      authorizationParams: { organization: 'org_viaparams' },
    });
    expect(url.searchParams.get('organization')).toBe('org_option');
  });

  test('startInteractiveLogin - forwards invitation without an organization and stores no organization', async () => {
    const mockTransactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const url = await newClient({ transactionStore: mockTransactionStore }).startInteractiveLogin({
      invitation: 'inv_ticket_789',
    });

    expect(url.searchParams.get('invitation')).toBe('inv_ticket_789');
    expect(url.searchParams.has('organization')).toBe(false);
    // Nothing to validate the ID token's organization claim against at the callback.
    expect(mockTransactionStore.set.mock.calls[0]?.[1]).not.toHaveProperty('organization');
  });

  test('startInteractiveLogin - forwards invitation via authorizationParams without an organization', async () => {
    const url = await newClient().startInteractiveLogin({ authorizationParams: { invitation: 'inv_ticket_789' } });

    expect(url.searchParams.get('invitation')).toBe('inv_ticket_789');
    expect(url.searchParams.has('organization')).toBe(false);
  });

  test('startInteractiveLogin - organization via client-level authorizationParams is resolved and stored', async () => {
    const mockTransactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      transactionStore: mockTransactionStore,
      authorizationParams: { redirect_uri: '/test_redirect_uri', organization: 'org_clientparams' },
    });

    const url = await serverClient.startInteractiveLogin();

    expect(url.searchParams.get('organization')).toBe('org_clientparams');
    expect(mockTransactionStore.set.mock.calls[0]?.[1]?.organization).toBe('org_clientparams');
  });

  test('startInteractiveLogin - throws OrganizationValidationError on a blank organization and stores nothing', async () => {
    const mockTransactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      transactionStore: mockTransactionStore,
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

    await expect(serverClient.startInteractiveLogin({ organization: '   ' })).rejects.toBeInstanceOf(
      OrganizationValidationError
    );
    expect(mockTransactionStore.set).not.toHaveBeenCalled();
  });

  test('startInteractiveLogin - forwards invitation alongside organization', async () => {
    const url = await newClient().startInteractiveLogin({
      organization: 'org_abc123',
      invitation: 'inv_ticket_789',
    });
    expect(url.searchParams.get('organization')).toBe('org_abc123');
    expect(url.searchParams.get('invitation')).toBe('inv_ticket_789');
  });

  test('startInteractiveLogin - does not add organization or invitation when not provided', async () => {
    const url = await newClient().startInteractiveLogin();
    expect(url.searchParams.has('organization')).toBe(false);
    expect(url.searchParams.has('invitation')).toBe(false);
  });

  test('startInteractiveLogin - stores the resolved organization in the transaction', async () => {
    const mockTransactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      transactionStore: mockTransactionStore,
      authorizationParams: { redirect_uri: '/test_redirect_uri' },
    });

    await serverClient.startInteractiveLogin({ organization: 'org_abc123' });

    expect(mockTransactionStore.set).toHaveBeenCalled();
    expect(mockTransactionStore.set.mock.calls[0]?.[1]?.organization).toBe('org_abc123');
  });

  // ─── completeInteractiveLogin: claim validation ──────────────────────

  const useOrgTokenHandler = (orgClaims: Record<string, unknown>) => {
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>', undefined, orgClaims),
          expires_in: 60,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );
  };

  const completeClientWithOrg = (organization?: string) => {
    const mockTransactionStore = {
      get: vi.fn().mockResolvedValue({ codeVerifier: 'test-code-verifier', organization }),
      set: vi.fn(),
      delete: vi.fn(),
    };
    const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: mockStateStore,
      transactionStore: mockTransactionStore,
    });
    return { serverClient, mockStateStore, mockTransactionStore };
  };

  test('completeInteractiveLogin - succeeds when the org_id claim matches the requested organization', async () => {
    useOrgTokenHandler({ org_id: 'org_abc123' });
    const { serverClient, mockStateStore } = completeClientWithOrg('org_abc123');

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(mockStateStore.set).toHaveBeenCalled();
  });

  test('completeInteractiveLogin - throws OrganizationValidationError and writes no session when the org_id claim mismatches', async () => {
    useOrgTokenHandler({ org_id: 'org_wrong' });
    const { serverClient, mockStateStore } = completeClientWithOrg('org_abc123');

    await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).rejects.toBeInstanceOf(
      OrganizationValidationError
    );
    expect(mockStateStore.set).not.toHaveBeenCalled();
  });

  test('completeInteractiveLogin - succeeds when the org_name claim matches case-insensitively', async () => {
    useOrgTokenHandler({ org_name: 'acme-corp' });
    const { serverClient, mockStateStore } = completeClientWithOrg('ACME-Corp');

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(mockStateStore.set).toHaveBeenCalled();
  });

  test('completeInteractiveLogin - throws OrganizationValidationError and writes no session when the org_name claim mismatches', async () => {
    useOrgTokenHandler({ org_name: 'other-corp' });
    const { serverClient, mockStateStore } = completeClientWithOrg('acme-corp');

    await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).rejects.toBeInstanceOf(
      OrganizationValidationError
    );
    expect(mockStateStore.set).not.toHaveBeenCalled();
  });

  test('completeInteractiveLogin - throws and writes no session when an org_id was requested but the token has no org claim', async () => {
    useOrgTokenHandler({});
    const { serverClient, mockStateStore } = completeClientWithOrg('org_abc123');

    await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).rejects.toBeInstanceOf(
      OrganizationValidationError
    );
    expect(mockStateStore.set).not.toHaveBeenCalled();
  });

  test('completeInteractiveLogin - does not validate when no organization was requested even if the token carries a claim', async () => {
    useOrgTokenHandler({ org_id: 'org_abc123' });
    const { serverClient, mockStateStore } = completeClientWithOrg(undefined);

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(mockStateStore.set).toHaveBeenCalled();
  });
});

test('signUp passes through and writes no session', async () => {
  let captured: Record<string, unknown> = {};
  server.use(http.post(`https://${domain}/dbconnections/signup`, async ({ request }) => {
    captured = (await request.json()) as Record<string, unknown>;
    return HttpResponse.json({ _id: 'abc', email: 'a@b.com', email_verified: false });
  }));
  const stateStore = new DefaultStateStore({ secret: '<secret>' });
  const setSpy = vi.spyOn(stateStore, 'set');
  const sc = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore,
  });
  const res = await sc.database.signUp({ email: 'a@b.com', password: 'pw', connection: 'db' });
  expect(res.id).toBe('abc');
  expect(captured.client_id).toBe('<client_id>');
  expect(setSpy).not.toHaveBeenCalled();
});

test('changePassword passes through and writes no session', async () => {
  server.use(http.post(`https://${domain}/dbconnections/change_password`, () =>
    new HttpResponse("We've just sent you an email to reset your password.", { status: 200 })));
  const stateStore = new DefaultStateStore({ secret: '<secret>' });
  const setSpy = vi.spyOn(stateStore, 'set');
  const sc = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore,
  });
  const msg = await sc.database.changePassword({ email: 'a@b.com', connection: 'db' });
  expect(msg).toContain('reset your password');
  expect(setSpy).not.toHaveBeenCalled();
});

test('signUp resolves the domain in resolver mode (T4.3)', async () => {
  let host: string | undefined;
  server.use(http.post(`https://${domain}/dbconnections/signup`, ({ request }) => {
    host = new URL(request.url).host;
    return HttpResponse.json({ id: 'x', email: 'a@b.com', email_verified: true });
  }));
  const sc = new ServerClient({
    domain: async () => domain,          // resolver mode
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
  });
  const res = await sc.database.signUp({ email: 'a@b.com', password: 'pw', connection: 'db' });
  expect(res.id).toBe('x');
  expect(host).toBe(domain);
});

test('changePassword resolves the domain in resolver mode (T4.3)', async () => {
  let host: string | undefined;
  server.use(http.post(`https://${domain}/dbconnections/change_password`, ({ request }) => {
    host = new URL(request.url).host;
    return new HttpResponse("We've just sent you an email to reset your password.", { status: 200 });
  }));
  const sc = new ServerClient({
    domain: async () => domain,          // resolver mode
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: new DefaultStateStore({ secret: '<secret>' }),
  });
  const msg = await sc.database.changePassword({ email: 'a@b.com', connection: 'db' });
  expect(msg).toContain('reset your password');
  expect(host).toBe(domain);
});
describe('revokeRefreshToken', () => {
  const revocationEndpoint = `https://${domain}/oauth/revoke`;

  const setupRevocation = (handler?: Parameters<typeof http.post>[1]) => {
    server.use(
      http.get(`https://${domain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({ ...mockOpenIdConfiguration, revocation_endpoint: revocationEndpoint })
      ),
      http.post(revocationEndpoint, handler ?? (() => new HttpResponse(null, { status: 200 })))
    );
  };

  test('should revoke the refresh token from the session', async () => {
    let capturedToken: string | null = null;
    setupRevocation(async ({ request }) => {
      const body = await request.formData();
      capturedToken = body.get('token') as string;
      return new HttpResponse(null, { status: 200 });
    });

    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn().mockResolvedValue(stateData), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await expect(serverClient.revokeRefreshToken()).resolves.toBeUndefined();
    expect(capturedToken).toBe('<refresh_token>');
  });

  test('should revoke an explicitly provided token', async () => {
    let capturedToken: string | null = null;
    setupRevocation(async ({ request }) => {
      const body = await request.formData();
      capturedToken = body.get('token') as string;
      return new HttpResponse(null, { status: 200 });
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await serverClient.revokeRefreshToken({ token: '<explicit_token>' });
    expect(capturedToken).toBe('<explicit_token>');
  });

  test('should throw MissingSessionError when no refresh token in session and none provided', async () => {
    setupRevocation();
    const mockStateStore = {
      get: vi.fn().mockResolvedValue(null),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    await expect(serverClient.revokeRefreshToken()).rejects.toThrowError(MissingSessionError);
  });

  test('should throw MissingSessionError when session exists but has no refresh token', async () => {
    setupRevocation();
    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: undefined,
      tokenSets: [],
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    const mockStateStore = {
      get: vi.fn().mockResolvedValue(stateData),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    await expect(serverClient.revokeRefreshToken()).rejects.toThrowError(MissingSessionError);
  });

  test('should throw TokenRevocationError when revocation request fails', async () => {
    setupRevocation(() =>
      HttpResponse.json({ error: '<error_code>', error_description: '<error_description>' }, { status: 400 })
    );

    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    mockStateStore.get.mockResolvedValue(stateData);

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    await expect(serverClient.revokeRefreshToken()).rejects.toThrowError(TokenRevocationError);
  });

  test('should revoke in resolver mode when session domain matches resolved domain', async () => {
    const domainResolver = vi.fn().mockResolvedValue('matched.local');

    let revokeCalled = false;

    server.use(
      http.get('https://matched.local/.well-known/openid-configuration', () =>
        HttpResponse.json({
          issuer: 'https://matched.local/',
          authorization_endpoint: 'https://matched.local/authorize',
          token_endpoint: 'https://matched.local/token',
          end_session_endpoint: 'https://matched.local/logout',
          revocation_endpoint: 'https://matched.local/oauth/revoke',
          jwks_uri: 'https://matched.local/.well-known/jwks.json',
        })
      ),
      http.post('https://matched.local/oauth/revoke', () => {
        revokeCalled = true;
        return new HttpResponse(null, { status: 200 });
      })
    );

    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      domain: 'matched.local',
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    const serverClient = new ServerClient({
      domain: domainResolver,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn().mockResolvedValue(stateData), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await expect(serverClient.revokeRefreshToken()).resolves.toBeUndefined();
    expect(revokeCalled).toBe(true);
  });

  test('should skip revocation in resolver mode when session domain does not match resolved domain', async () => {
    const domainResolver = vi.fn().mockResolvedValue('resolver.local');

    let revokeCalled = false;

    server.use(
      http.post('https://session.local/oauth/revoke', () => {
        revokeCalled = true;
        return new HttpResponse(null, { status: 200 });
      }),
      http.post('https://resolver.local/oauth/revoke', () => {
        revokeCalled = true;
        return new HttpResponse(null, { status: 200 });
      })
    );

    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      domain: 'session.local',
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    const serverClient = new ServerClient({
      domain: domainResolver,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn().mockResolvedValue(stateData), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await expect(serverClient.revokeRefreshToken()).resolves.toBeUndefined();
    expect(revokeCalled).toBe(false);
  });

  test('should skip revocation in resolver mode when session has no stored domain', async () => {
    const domainResolver = vi.fn().mockResolvedValue('resolver.local');
    let revokeCalled = false;

    server.use(
      http.post('https://resolver.local/oauth/revoke', () => {
        revokeCalled = true;
        return new HttpResponse(null, { status: 200 });
      })
    );

    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      // no domain field
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    const serverClient = new ServerClient({
      domain: domainResolver,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: { get: vi.fn().mockResolvedValue(stateData), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await expect(serverClient.revokeRefreshToken()).resolves.toBeUndefined();
    expect(revokeCalled).toBe(false);
  });
});

describe('logout revocation', () => {
  const revocationEndpoint = `https://${domain}/oauth/revoke`;

  const setupRevocation = (handler?: Parameters<typeof http.post>[1]) => {
    server.use(
      http.get(`https://${domain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({ ...mockOpenIdConfiguration, revocation_endpoint: revocationEndpoint })
      ),
      http.post(revocationEndpoint, handler ?? (() => new HttpResponse(null, { status: 200 })))
    );
  };

  test('should revoke refresh token before clearing session on logout', async () => {
    const ops: string[] = [];
    setupRevocation(() => {
      ops.push('revoke');
      return new HttpResponse(null, { status: 200 });
    });

    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn().mockImplementation(() => {
        ops.push('delete');
        return Promise.resolve();
      }),
      deleteByLogoutToken: vi.fn(),
    };

    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    mockStateStore.get.mockResolvedValue(stateData);

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    await serverClient.logout({ returnTo: '/after-logout' });

    expect(ops).toEqual(['revoke', 'delete']);
  });

  test('should continue with logout even if revocation fails', async () => {
    setupRevocation(() => HttpResponse.json({ error: 'server_error' }, { status: 500 }));

    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    mockStateStore.get.mockResolvedValue(stateData);

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const url = await serverClient.logout({ returnTo: '/after-logout' });

    expect(url).toBeDefined();
    expect(mockStateStore.delete).toHaveBeenCalled();
  });

  test('should revoke and delete session in resolver mode when session domain matches resolved domain', async () => {
    const matchedDomain = 'matched.local';
    const revocationEndpointMatched = `https://${matchedDomain}/oauth/revoke`;

    let revokeCalled = false;
    server.use(
      http.get(`https://${matchedDomain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `https://${matchedDomain}/`,
          authorization_endpoint: `https://${matchedDomain}/authorize`,
          token_endpoint: `https://${matchedDomain}/token`,
          end_session_endpoint: `https://${matchedDomain}/logout`,
          revocation_endpoint: revocationEndpointMatched,
          jwks_uri: `https://${matchedDomain}/.well-known/jwks.json`,
        })
      ),
      http.post(revocationEndpointMatched, () => {
        revokeCalled = true;
        return new HttpResponse(null, { status: 200 });
      })
    );

    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      domain: matchedDomain,
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    mockStateStore.get.mockResolvedValue(stateData);

    const serverClient = new ServerClient({
      domain: vi.fn().mockResolvedValue(matchedDomain),
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const url = await serverClient.logout({ returnTo: '/after-logout' });

    expect(revokeCalled).toBe(true);
    expect(mockStateStore.delete).toHaveBeenCalled();
    expect(url).toBeDefined();
  });

  test('should skip revocation and session deletion in resolver mode when session domain does not match resolved domain', async () => {
    const sessionDomain = 'session.local';
    const resolverDomain = 'resolver.local';

    server.use(
      http.get(`https://${resolverDomain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `https://${resolverDomain}/`,
          authorization_endpoint: `https://${resolverDomain}/authorize`,
          token_endpoint: `https://${resolverDomain}/token`,
          end_session_endpoint: `https://${resolverDomain}/logout`,
          revocation_endpoint: `https://${resolverDomain}/oauth/revoke`,
          jwks_uri: `https://${resolverDomain}/.well-known/jwks.json`,
        })
      )
    );

    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const stateData: StateData = {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      domain: sessionDomain,
      internal: { sid: '<sid>', createdAt: Date.now() },
    };

    mockStateStore.get.mockResolvedValue(stateData);

    const serverClient = new ServerClient({
      domain: vi.fn().mockResolvedValue(resolverDomain),
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const url = await serverClient.logout({ returnTo: '/after-logout' });

    expect(mockStateStore.delete).not.toHaveBeenCalled();
    expect(url).toBeDefined();
  });
});

// ============================================================================
// Session Transfer Token (STT) — impersonation via session transfer
// ============================================================================

const SESSION_TRANSFER_TOKEN_TYPE = 'urn:auth0:params:oauth:token-type:session_transfer_token';
const ID_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';

const sessionStateWith = (idToken: string, refreshToken?: string): StateData => ({
  user: { sub: 'agent_123' },
  idToken,
  refreshToken,
  tokenSets: [],
  domain,
  internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
});

test('requestSessionTransferToken - throws MissingRequiredArgumentError for a blank subjectToken (before any session read or network call)', async () => {
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(await generateToken(domain, 'agent_123', '<client_id>'), '<refresh_token>')),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await expect(
      serverClient.requestSessionTransferToken({ subjectToken: '   ', subjectTokenType: 'urn:acme:customer-subject' })
    ).rejects.toThrowError(MissingRequiredArgumentError);
    // Must fail client-side without reading the session, refreshing, or hitting the network.
    expect(mockStateStore.get).not.toHaveBeenCalled();
    expect(mockStateStore.set).not.toHaveBeenCalled();
    expect(exchangeSpy).not.toHaveBeenCalled();
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - throws MissingRequiredArgumentError for a blank subjectTokenType', async () => {
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(await generateToken(domain, 'agent_123', '<client_id>'), '<refresh_token>')),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await expect(
      serverClient.requestSessionTransferToken({ subjectToken: 'customer-proof-token', subjectTokenType: '   ' })
    ).rejects.toThrowError(MissingRequiredArgumentError);
    expect(mockStateStore.get).not.toHaveBeenCalled();
    expect(exchangeSpy).not.toHaveBeenCalled();
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - parses the STT result and branches on issuedTokenType', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const result = await serverClient.requestSessionTransferToken({
    subjectToken: 'customer-proof-token',
    subjectTokenType: 'urn:acme:customer-subject',
  });

  expect(result.issuedTokenType).toBe(SESSION_TRANSFER_TOKEN_TYPE);
  expect(result.sessionTransferToken).toBe('<opaque-session-transfer-token>');
  // token_type is informational only (never branched on); openid-client normalizes it to lowercase.
  expect(result.tokenType?.toLowerCase()).toBe('n_a');
  expect(result.expiresIn).toBeGreaterThan(0);
  // The STT must never be placed in an access-token field.
  expect((result as unknown as { accessToken?: string }).accessToken).toBeUndefined();
});

test.each([
  [
    'another token type',
    'urn:ietf:params:oauth:token-type:access_token',
    '"urn:ietf:params:oauth:token-type:access_token"',
  ],
  ['no issued_token_type', undefined, '"(missing)"'],
])(
  'requestSessionTransferToken - throws unexpected_issued_token_type when the server returns %s',
  async (_, issuedTokenType, shown) => {
    // A response that is not an STT must never be returned as `sessionTransferToken`: the caller
    // would put it in the redirect URL to the target app.
    const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
    const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken').mockResolvedValue(
      Object.assign(new TokenResponse('<not-an-stt>', Date.now() / 1000 + 60), {
        issuedTokenType,
        tokenType: 'Bearer',
      })
    );

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: {
        get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
        set: vi.fn(),
        delete: vi.fn(),
        deleteByLogoutToken: vi.fn(),
      },
    });

    try {
      const error = await serverClient
        .requestSessionTransferToken({
          subjectToken: 'customer-proof-token',
          subjectTokenType: 'urn:acme:customer-subject',
        })
        .catch((e: unknown) => e);

      expect(error).toBeInstanceOf(TokenExchangeError);
      expect((error as TokenExchangeError).code).toBe('unexpected_issued_token_type');
      expect((error as TokenExchangeError).message).toContain(shown);
      expect((error as TokenExchangeError).message).not.toContain('<not-an-stt>');
    } finally {
      exchangeSpy.mockRestore();
    }
  }
);

test('requestSessionTransferToken - never persists the STT (stateless exchange)', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  await serverClient.requestSessionTransferToken({
    subjectToken: 'customer-proof-token',
    subjectTokenType: 'urn:acme:customer-subject',
  });

  // The actor was already fresh, so no refresh/persist happened: nothing written to the store.
  expect(mockStateStore.set).not.toHaveBeenCalled();
});

test('requestSessionTransferToken - sources the actor from the agent session ID token', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    expect(exchangeSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        actorToken: agentIdToken,
        actorTokenType: ID_TOKEN_TYPE,
        audience: `urn:${domain}:session_transfer`,
        subjectToken: 'customer-proof-token',
        subjectTokenType: 'urn:acme:customer-subject',
      }),
      undefined
    );
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - honours an explicit actor override (no session read)', async () => {
  const explicitActor = await generateToken(domain, 'explicit_agent', '<client_id>');
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const mockStateStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
      actor: { token: explicitActor, type: ID_TOKEN_TYPE },
    });

    // With an explicit actor, the session must not be read for the actor.
    expect(mockStateStore.get).not.toHaveBeenCalled();
    expect(exchangeSpy).toHaveBeenCalledWith(
      expect.objectContaining({ actorToken: explicitActor, actorTokenType: ID_TOKEN_TYPE }),
      undefined
    );
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - defaults the explicit actor type to the ID token URN', async () => {
  const explicitActor = await generateToken(domain, 'explicit_agent', '<client_id>');
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
      actor: { token: explicitActor },
    });

    expect(exchangeSpy).toHaveBeenCalledWith(expect.objectContaining({ actorTokenType: ID_TOKEN_TYPE }), undefined);
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - throws ACTOR_UNAVAILABLE for a blank explicit actor token (no session fallback)', async () => {
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');
  // A valid session exists — but an explicit (blank) actor must NOT silently fall back to it.
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(await generateToken(domain, 'agent_123', '<client_id>'), '<refresh_token>')),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await expect(
      serverClient.requestSessionTransferToken({
        subjectToken: 'customer-proof-token',
        subjectTokenType: 'urn:acme:customer-subject',
        actor: { token: '   ' },
      })
    ).rejects.toThrowError(expect.objectContaining({ name: 'TokenExchangeError', code: 'actor_unavailable' }));
    // Must fail client-side without reading the session or hitting the network.
    expect(mockStateStore.get).not.toHaveBeenCalled();
    expect(exchangeSpy).not.toHaveBeenCalled();
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - throws ACTOR_UNAVAILABLE (client-side) when no actor and no session', async () => {
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(undefined),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await expect(
      serverClient.requestSessionTransferToken({
        subjectToken: 'customer-proof-token',
        subjectTokenType: 'urn:acme:customer-subject',
      })
    ).rejects.toThrowError(
      expect.objectContaining({ name: 'TokenExchangeError', code: 'actor_unavailable' })
    );
    // No network call must have been made.
    expect(exchangeSpy).not.toHaveBeenCalled();
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - throws ACTOR_UNAVAILABLE when session ID token is expired and no refresh token', async () => {
  const expiredIdToken = await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h');
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(expiredIdToken, undefined)),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await expect(
      serverClient.requestSessionTransferToken({
        subjectToken: 'customer-proof-token',
        subjectTokenType: 'urn:acme:customer-subject',
      })
    ).rejects.toThrowError(expect.objectContaining({ code: 'actor_unavailable' }));
    expect(exchangeSpy).not.toHaveBeenCalled();
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - throws ACTOR_UNAVAILABLE when the session belongs to a different domain (resolver mode)', async () => {
  const agentIdToken = await generateToken('other.custom.example.com', 'agent_123', '<client_id>');
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const serverClient = new ServerClient({
    // Resolver mode: the request resolves to a different domain than the session's.
    domain: async () => 'tenant.custom.example.com',
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi
        .fn()
        .mockResolvedValue({ ...sessionStateWith(agentIdToken, '<refresh_token>'), domain: 'other.custom.example.com' }),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  try {
    await expect(
      serverClient.requestSessionTransferToken({
        subjectToken: 'customer-proof-token',
        subjectTokenType: 'urn:acme:customer-subject',
      })
    ).rejects.toThrowError(expect.objectContaining({ code: 'actor_unavailable' }));
    expect(exchangeSpy).not.toHaveBeenCalled();
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - sources the actor from the session and exchanges when the resolved domain matches (resolver mode)', async () => {
  // The negative resolver test above short-circuits before the exchange. This covers the opposite
  // side: resolved domain matches the session's domain, so the real session read happens, the actor
  // is sourced from the session ID token, and the exchange runs through to a minted STT.
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');

  // Capture the wire params so we can assert the actor came from the real session.
  let capturedActorToken: string | null = null;
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      const info = new URLSearchParams(await request.text());
      capturedActorToken = info.get('actor_token');
      return HttpResponse.json({
        access_token: '<opaque-session-transfer-token>',
        issued_token_type: SESSION_TRANSFER_TOKEN_TYPE,
        token_type: 'N_A',
        expires_in: 60,
      });
    })
  );

  const serverClient = new ServerClient({
    // Resolver mode: the request resolves to the SAME domain as the session's.
    domain: async () => domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue({ ...sessionStateWith(agentIdToken, '<refresh_token>'), domain }),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  const result = await serverClient.requestSessionTransferToken({
    subjectToken: 'customer-proof-token',
    subjectTokenType: 'urn:acme:customer-subject',
  });

  expect(result.issuedTokenType).toBe(SESSION_TRANSFER_TOKEN_TYPE);
  expect(result.sessionTransferToken).toBe('<opaque-session-transfer-token>');
  // The actor token on the wire must be the session's ID token, not fabricated or empty.
  expect(capturedActorToken).toBe(agentIdToken);
});

test('requestSessionTransferToken - is NOT capped by the session_expiry ceiling (CTE is out of scope for session_expiry)', async () => {
  // The session_expiry ceiling is scoped to the Auth Code flow. STT actor sourcing is deliberately
  // not gated on it, mirroring the Token Vault decision (connection tokens are also un-gated). A
  // past-ceiling sessionExpiresAt must therefore still mint the STT rather than throw.
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const mockStateStore = {
    get: vi
      .fn()
      .mockResolvedValue({ ...sessionStateWith(agentIdToken, '<refresh_token>'), sessionExpiresAt: Math.floor(Date.now() / 1000) - 60 }),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const result = await serverClient.requestSessionTransferToken({
    subjectToken: 'customer-proof-token',
    subjectTokenType: 'urn:acme:customer-subject',
  });

  expect(result.issuedTokenType).toBe(SESSION_TRANSFER_TOKEN_TYPE);
  expect(result.sessionTransferToken).toBe('<opaque-session-transfer-token>');
  // The session must NOT be cleared for a past-ceiling value on this path.
  expect(mockStateStore.delete).not.toHaveBeenCalled();
});

test('requestSessionTransferToken - refreshes an expired session ID token and uses the fresh one as actor', async () => {
  const expiredIdToken = await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h');
  const freshIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const refreshedResponse = new TokenResponse('<new_access_token>', Date.now() / 1000 + 3600, freshIdToken, '<new_refresh_token>');
  const refreshSpy = vi
    .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
    .mockResolvedValue(refreshedResponse);
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(expiredIdToken, '<refresh_token>')),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    expect(refreshSpy).toHaveBeenCalledWith(expect.objectContaining({ refreshToken: '<refresh_token>' }), undefined);
    expect(exchangeSpy).toHaveBeenCalledWith(expect.objectContaining({ actorToken: freshIdToken }), undefined);
    // The refreshed agent session must be persisted (refresh-token rotation coherence).
    expect(mockStateStore.set).toHaveBeenCalled();
  } finally {
    refreshSpy.mockRestore();
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - does not save a session that a logout deleted during the actor refresh', async () => {
  const expiredIdToken = await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h');
  const freshIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const refreshSpy = vi
    .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
    .mockResolvedValue(new TokenResponse('<new_access_token>', Date.now() / 1000 + 3600, freshIdToken, '<new_refresh_token>'));
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const mockStateStore = {
    // The session is there when the actor is read, and gone when it is read again after the refresh.
    get: vi.fn().mockResolvedValueOnce(sessionStateWith(expiredIdToken, '<refresh_token>')).mockResolvedValue(undefined),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    expect(mockStateStore.get).toHaveBeenCalledTimes(2);
    expect(mockStateStore.set).not.toHaveBeenCalled();
    expect(exchangeSpy).toHaveBeenCalledWith(expect.objectContaining({ actorToken: freshIdToken }), undefined);
  } finally {
    refreshSpy.mockRestore();
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - keeps the user of the agent session in sync with the refreshed ID token', async () => {
  const expiredIdToken = await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h');
  const freshIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const refreshedResponse = new TokenResponse(
    '<new_access_token>',
    Date.now() / 1000 + 3600,
    freshIdToken,
    '<new_refresh_token>',
    undefined,
    asIdTokenClaims({ sub: 'agent_123', name: 'Agent Renamed' })
  );
  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(expiredIdToken, '<refresh_token>')),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshedResponse);
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    const persisted = mockStateStore.set.mock.calls[0]?.[1] as StateData;
    expect(persisted.idToken).toBe(freshIdToken);
    expect(persisted.user).toEqual({ sub: 'agent_123', name: 'Agent Renamed' });
  } finally {
    refreshSpy.mockRestore();
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - keeps the login claims of the agent session when the refreshed ID token omits them', async () => {
  const expiredIdToken = await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h');
  const freshIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const loginClaims = { sid: '<sid_at_login>', auth_time: 1_700_000_000, amr: ['pwd', 'mfa'] };
  // Like the ID token of a real refresh, this one has no `amr`, and carries another `sid`.
  const refreshedResponse = new TokenResponse(
    '<new_access_token>',
    Date.now() / 1000 + 3600,
    freshIdToken,
    '<new_refresh_token>',
    undefined,
    asIdTokenClaims({ sub: 'agent_123', name: 'Agent Renamed', sid: '<sid_of_refresh>' })
  );
  const mockStateStore = {
    get: vi.fn().mockResolvedValue({
      ...sessionStateWith(expiredIdToken, '<refresh_token>'),
      user: { sub: 'agent_123', name: 'Agent', ...loginClaims },
    }),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshedResponse);
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    const persisted = mockStateStore.set.mock.calls[0]?.[1] as StateData;
    expect(persisted.user).toEqual({ sub: 'agent_123', name: 'Agent Renamed', ...loginClaims });
  } finally {
    refreshSpy.mockRestore();
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - does not save a session that a logout deleted during the actor refresh', async () => {
  const expiredIdToken = await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h');
  const freshIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const refreshSpy = vi
    .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
    .mockResolvedValue(new TokenResponse('<new_access_token>', Date.now() / 1000 + 3600, freshIdToken, '<new_refresh_token>'));
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const mockStateStore = {
    // The session is there when the actor is read, and gone when it is read again after the refresh.
    get: vi.fn().mockResolvedValueOnce(sessionStateWith(expiredIdToken, '<refresh_token>')).mockResolvedValue(undefined),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    expect(mockStateStore.get).toHaveBeenCalledTimes(2);
    expect(mockStateStore.set).not.toHaveBeenCalled();
    expect(exchangeSpy).toHaveBeenCalledWith(expect.objectContaining({ actorToken: freshIdToken }), undefined);
  } finally {
    refreshSpy.mockRestore();
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - throws ACTOR_UNAVAILABLE when refresh fails', async () => {
  const expiredIdToken = await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h');
  const refreshSpy = vi
    .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
    .mockRejectedValue(new Error('refresh failed'));
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const mockStateStore = {
    get: vi.fn().mockResolvedValue(sessionStateWith(expiredIdToken, '<refresh_token>')),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: mockStateStore,
  });

  try {
    await expect(
      serverClient.requestSessionTransferToken({
        subjectToken: 'customer-proof-token',
        subjectTokenType: 'urn:acme:customer-subject',
      })
    ).rejects.toThrowError(expect.objectContaining({ code: 'actor_unavailable' }));
    expect(exchangeSpy).not.toHaveBeenCalled();
  } finally {
    refreshSpy.mockRestore();
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - surfaces SETACTOR_REQUIRED as a TokenExchangeError from the server', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  // Force the server to see no actor even though the SDK sends one, by overriding the handler
  // to always return the setActor-required error for the session_transfer audience.
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, () =>
      HttpResponse.json(
        {
          error: 'invalid_request',
          error_description: 'setActor is required when requesting a session transfer token via token exchange.',
        },
        { status: 400 }
      )
    )
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      name: 'TokenExchangeError',
      cause: expect.objectContaining({
        error_description: 'setActor is required when requesting a session transfer token via token exchange.',
      }),
    })
  );
});

test('requestSessionTransferToken - surfaces SESSION_TRANSFER_DISABLED as a TokenExchangeError from the server', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  // The tenant has the session-transfer feature disabled; the server rejects the exchange. This
  // takes the same path as SETACTOR_REQUIRED, so both server errors need coverage.
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, () =>
      HttpResponse.json(
        {
          error: 'invalid_request',
          error_description: 'Session transfer is not enabled for this tenant.',
        },
        { status: 400 }
      )
    )
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      name: 'TokenExchangeError',
      cause: expect.objectContaining({
        error_description: 'Session transfer is not enabled for this tenant.',
      }),
    })
  );
});

test('requestSessionTransferToken - builds the session_transfer audience from the resolved (MCD) domain', async () => {
  const customDomain = 'tenant.custom.example.com';
  const agentIdToken = await generateToken(customDomain, 'agent_123', '<client_id>');
  const exchangeSpy = vi
    .spyOn(AuthClient.prototype, 'exchangeToken')
    .mockResolvedValue(
      Object.assign(new TokenResponse('<stt>', Date.now() / 1000 + 60), {
        issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
        tokenType: 'N_A',
      })
    );

  const serverClient = new ServerClient({
    domain: async () => customDomain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue({ ...sessionStateWith(agentIdToken, '<refresh_token>'), domain: customDomain }),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    expect(exchangeSpy).toHaveBeenCalledWith(
      expect.objectContaining({ audience: `urn:${customDomain}:session_transfer` }),
      undefined
    );
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - forwards scope and extra params', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
      scope: 'openid profile read:tickets',
      extra: { reason: 'Investigating TCK-4821' },
    });

    expect(exchangeSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        scope: 'openid profile read:tickets',
        extra: { reason: 'Investigating TCK-4821' },
      }),
      undefined
    );
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - forwards organization on the mint request', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
      organization: 'org_abc123',
    });

    expect(exchangeSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        organization: 'org_abc123',
      }),
      undefined
    );
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - omits organization when not provided', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  try {
    await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    expect(exchangeSpy).toHaveBeenCalledWith(
      expect.not.objectContaining({
        organization: expect.anything(),
      }),
      undefined
    );
  } finally {
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - throws when organization is blank', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  await expect(
    serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
      organization: '   ',
    })
  ).rejects.toThrowError(OrganizationValidationError);
});

test('requestSessionTransferToken - rejects a blank organization before refreshing the agent session', async () => {
  // An already-expired session ID token: resolving the actor would refresh it, hitting the network
  // and persisting the rotated tokens. A blank organization must be caught before any of that.
  const expiredAgentIdToken = await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, 0);
  const stateStoreSet = vi.fn();
  const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue(sessionStateWith(expiredAgentIdToken, '<refresh_token>')),
      set: stateStoreSet,
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  try {
    await expect(
      serverClient.requestSessionTransferToken({
        subjectToken: 'customer-proof-token',
        subjectTokenType: 'urn:acme:customer-subject',
        organization: '   ',
      })
    ).rejects.toThrowError(OrganizationValidationError);

    expect(refreshSpy).not.toHaveBeenCalled();
    expect(exchangeSpy).not.toHaveBeenCalled();
    expect(stateStoreSet).not.toHaveBeenCalled();
  } finally {
    refreshSpy.mockRestore();
    exchangeSpy.mockRestore();
  }
});

test('requestSessionTransferToken - reports expiresIn as 0 (not NaN) when the server omits expires_in', async () => {
  const agentIdToken = await generateToken(domain, 'agent_123', '<client_id>');
  // Simulate a response with no `expires_in`: TokenResponse.expiresAt is then NaN.
  const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken').mockResolvedValue(
    Object.assign(new TokenResponse('<stt>', NaN), {
      issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
      tokenType: 'N_A',
    })
  );

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: {
      get: vi.fn().mockResolvedValue(sessionStateWith(agentIdToken, '<refresh_token>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    },
  });

  try {
    const result = await serverClient.requestSessionTransferToken({
      subjectToken: 'customer-proof-token',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    expect(result.expiresIn).toBe(0);
    expect(Number.isNaN(result.expiresIn)).toBe(false);
  } finally {
    exchangeSpy.mockRestore();
  }
});

describe('requestSessionTransferToken - beforeSessionSaved on the actor refresh', () => {
  const createClient = (stateStore: StateStore) =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });

  const sttOptions = { subjectToken: 'customer-proof-token', subjectTokenType: 'urn:acme:customer-subject' };

  /** A session whose ID token has expired, so resolving the actor refreshes it. */
  const expiredSession = async () => {
    const stateStore = {
      get: vi
        .fn()
        .mockResolvedValue(
          sessionStateWith(
            await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h'),
            '<refresh_token>'
          )
        ),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    return stateStore;
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('runs beforeSessionSaved on the refreshed session and saves what it returns', async () => {
    const stateStore = await expiredSession();
    const freshIdToken = await generateToken(domain, 'agent_123', '<client_id>', undefined, {
      name: 'Agent',
    });
    const refreshed = Object.assign(
      new TokenResponse('<at>', Date.now() / 1000 + 3600, freshIdToken, '<new_refresh_token>'),
      { claims: { sub: 'agent_123', name: 'Agent' } as unknown as TokenResponse['claims'] }
    );
    vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshed);
    // The hook adds to the stored user.
    const beforeSessionSaved = vi.fn((stateData: StateData) => ({
      ...stateData,
      user: { ...stateData.user, department: 'support' } as StateData['user'],
    }));

    await createClient(stateStore).requestSessionTransferToken({ ...sttOptions, beforeSessionSaved });

    expect(beforeSessionSaved).toHaveBeenCalledWith(
      expect.objectContaining({ idToken: freshIdToken, refreshToken: '<new_refresh_token>' }),
      {
        idTokenClaims: { sub: 'agent_123', name: 'Agent' },
        previousStateData: expect.objectContaining({ refreshToken: '<refresh_token>' }),
      }
    );
    expect(stateStore.set).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({
        user: expect.objectContaining({ department: 'support' }),
      }),
      false,
      undefined
    );
  });

  test.each([
    ['a logout', () => undefined],
    [
      'a login of another user',
      async () => sessionStateWith(await generateToken(domain, 'agent_456', '<client_id>'), '<refresh_token_other>'),
    ],
    [
      'another refresh that rotated the refresh token',
      async () =>
        sessionStateWith(
          await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h'),
          '<refresh_token_other_tab>'
        ),
    ],
  ])(
    '%s while the hook runs: the hook state is not saved, and the refreshed ID token is the actor',
    async (_, written) => {
      const stateStore = await expiredSession();
      const freshIdToken = await generateToken(domain, 'agent_123', '<client_id>');
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(
        new TokenResponse('<at>', Date.now() / 1000 + 3600, freshIdToken, '<new_refresh_token>')
      );
      const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');
      const writtenSession = await written();
      const beforeSessionSaved = vi.fn(async (stateData: StateData) => {
        // Another request (another tab) writes the session while the hook runs.
        stateStore.get.mockResolvedValue(writtenSession);
        return stateData;
      });

      await createClient(stateStore).requestSessionTransferToken({ ...sttOptions, beforeSessionSaved });

      expect(beforeSessionSaved).toHaveBeenCalledOnce();
      expect(stateStore.set).not.toHaveBeenCalled();
      expect(exchangeSpy).toHaveBeenCalledWith(expect.objectContaining({ actorToken: freshIdToken }), undefined);
    }
  );

  test('a throwing beforeSessionSaved saves nothing and requests no STT', async () => {
    const stateStore = await expiredSession();
    vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(
      new TokenResponse('<at>', Date.now() / 1000 + 3600, await generateToken(domain, 'agent_123', '<client_id>'))
    );
    const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');
    const hookError = new Error('hook failed');

    await expect(
      createClient(stateStore).requestSessionTransferToken({
        ...sttOptions,
        beforeSessionSaved: () => {
          throw hookError;
        },
      })
    ).rejects.toBe(hookError);
    expect(stateStore.set).not.toHaveBeenCalled();
    expect(exchangeSpy).not.toHaveBeenCalled();
  });

  test('does not call beforeSessionSaved when the session ID token is still valid', async () => {
    const beforeSessionSaved = vi.fn();
    const stateStore = {
      get: vi.fn().mockResolvedValue(sessionStateWith(await generateToken(domain, 'agent_123', '<client_id>'), '<rt>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    await createClient(stateStore).requestSessionTransferToken({ ...sttOptions, beforeSessionSaved });

    expect(beforeSessionSaved).not.toHaveBeenCalled();
    expect(stateStore.set).not.toHaveBeenCalled();
  });
});

describe('requestSessionTransferToken - actor refresh, reason and expiresIn', () => {
  const createClient = (stateStore: StateStore) =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });

  const sttOptions = { subjectToken: 'customer-proof-token', subjectTokenType: 'urn:acme:customer-subject' };

  /** A session whose ID token has expired, so resolving the actor refreshes it. */
  const expiredSession = async () => {
    const stateStore = {
      get: vi
        .fn()
        .mockResolvedValue(
          sessionStateWith(
            await generateToken(domain, 'agent_123', '<client_id>', undefined, undefined, '-1h'),
            '<refresh_token>'
          )
        ),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    return stateStore;
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('keeps the refresh error as cause, so isMfaRequiredError narrows an mfa_required refresh', async () => {
    const stateStore = await expiredSession();
    vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockRejectedValue(
      new TokenByRefreshTokenError('refresh failed', {
        error: 'mfa_required',
        error_description: 'Multifactor authentication required',
        mfa_token: '<mfa_token>',
      } as ConstructorParameters<typeof TokenByRefreshTokenError>[1])
    );
    const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');

    const error = await createClient(stateStore)
      .requestSessionTransferToken(sttOptions)
      .catch((e: unknown) => e);

    expect((error as TokenExchangeError).code).toBe('actor_unavailable');
    expect(isMfaRequiredError(error)).toBe(true);
    expect((error as TokenExchangeError).cause?.mfa_token).toBe('<mfa_token>');
    expect(exchangeSpy).not.toHaveBeenCalled();
  });

  test('passes requestOptions (signal, headers) to the actor refresh as well as the exchange', async () => {
    const stateStore = await expiredSession();
    const freshIdToken = await generateToken(domain, 'agent_123', '<client_id>');
    const refreshSpy = vi
      .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
      .mockResolvedValue(new TokenResponse('<at>', Date.now() / 1000 + 3600, freshIdToken, '<new_refresh_token>'));
    const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');
    const requestOptions = { signal: new AbortController().signal, headers: { 'x-request-id': '<id>' } };

    await createClient(stateStore).requestSessionTransferToken(sttOptions, undefined, requestOptions);

    expect(refreshSpy).toHaveBeenCalledWith({ refreshToken: '<refresh_token>' }, requestOptions);
    expect(exchangeSpy).toHaveBeenCalledWith(expect.objectContaining({ actorToken: freshIdToken }), requestOptions);
  });

  /** A client on its own domain (so its discovery cache is cold) whose agent session ID token has expired. */
  const clientWithExpiredSessionOn = async (clientDomain: string, customFetch: typeof fetch) => {
    const idToken = await generateToken(clientDomain, 'agent_123', '<client_id>', undefined, undefined, '-1h');
    return new ServerClient({
      domain: clientDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      customFetch,
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: {
        get: vi.fn().mockResolvedValue({ ...sessionStateWith(idToken, '<refresh_token>'), domain: clientDomain }),
        set: vi.fn(),
        delete: vi.fn(),
        deleteByLogoutToken: vi.fn(),
      },
    });
  };

  test('exposes statusCode and headers (without set-cookie) of a failed actor refresh, as getAccessToken does', async () => {
    const clientDomain = 'stt-refresh-429.auth0.local';
    const client = await clientWithExpiredSessionOn(clientDomain, (async (input: RequestInfo | URL) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.endsWith('/.well-known/openid-configuration')) {
        return Response.json({
          issuer: `https://${clientDomain}/`,
          token_endpoint: `https://${clientDomain}/oauth/token`,
        });
      }
      return new Response(JSON.stringify({ error: 'too_many_requests', error_description: 'slow down' }), {
        status: 429,
        headers: { 'content-type': 'application/json', 'retry-after': '30', 'set-cookie': 'did=<cookie>' },
      });
    }) as typeof fetch);

    const error = (await client.requestSessionTransferToken(sttOptions).catch((e: unknown) => e)) as TokenExchangeError;

    expect(error.code).toBe('actor_unavailable');
    expect(error.cause?.error).toBe('too_many_requests');
    expect(error.statusCode).toBe(429);
    expect(error.headers?.get('retry-after')).toBe('30');
    expect(error.headers?.has('set-cookie')).toBe(false);
  });

  test('does not expose the raw discovery response when the actor refresh fails on a cold discovery cache', async () => {
    const client = await clientWithExpiredSessionOn(
      'stt-refresh-cold.auth0.local',
      (async () => new Response('down', { status: 503, headers: { 'set-cookie': 'edge=<cookie>' } })) as typeof fetch
    );

    const error = (await client.requestSessionTransferToken(sttOptions).catch((e: unknown) => e)) as TokenExchangeError;

    expect(error.code).toBe('actor_unavailable');
    expect(error.cause).toBeUndefined();
    expect(error.statusCode).toBeUndefined();
    expect(error.headers).toBeUndefined();
  });

  test.each([
    ['sends reason', { reason: 'support ticket 42' }, 'support ticket 42'],
    [
      'prefers reason over extra.reason',
      { reason: 'support ticket 42', extra: { reason: 'from extra' } },
      'support ticket 42',
    ],
    ['keeps extra.reason when reason is not set', { extra: { reason: 'from extra' } }, 'from extra'],
  ])('%s', async (_, options, expected) => {
    let sentReasons: string[] = [];
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        sentReasons = (await request.formData()).getAll('reason') as string[];
        return HttpResponse.json({
          access_token: '<stt>',
          issued_token_type: SESSION_TRANSFER_TOKEN_TYPE,
          token_type: 'N_A',
          expires_in: 60,
        });
      })
    );
    const stateStore = {
      get: vi.fn().mockResolvedValue(sessionStateWith(await generateToken(domain, 'agent_123', '<client_id>'), '<rt>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    await createClient(stateStore).requestSessionTransferToken({ ...sttOptions, ...options });

    expect(sentReasons).toEqual([expected]);
  });

  test('reports expiresIn exactly as the server sent expires_in', async () => {
    const stateStore = {
      get: vi.fn().mockResolvedValue(sessionStateWith(await generateToken(domain, 'agent_123', '<client_id>'), '<rt>')),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const result = await createClient(stateStore).requestSessionTransferToken(sttOptions);

    expect(result.expiresIn).toBe(60);
  });
});

test('buildSessionTransferRedirect - appends the URL-encoded STT as a query parameter', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  const url = serverClient.buildSessionTransferRedirect('https://app.example.com/auth/login', {
    sessionTransferToken: 'stt with/special+chars',
    issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
    expiresIn: 60,
  });

  expect(url.origin).toBe('https://app.example.com');
  expect(url.pathname).toBe('/auth/login');
  expect(url.searchParams.get('session_transfer_token')).toBe('stt with/special+chars');
  // The raw query string must be percent-encoded.
  expect(url.search).toContain('session_transfer_token=stt+with%2Fspecial%2Bchars');
  expect(url.searchParams.get('organization')).toBeNull();
});

test('buildSessionTransferRedirect - includes organization when provided', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  const url = serverClient.buildSessionTransferRedirect(
    'https://app.example.com/auth/login',
    { sessionTransferToken: 'stt-123', issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE, expiresIn: 60 },
    { organization: 'org_globex' }
  );

  expect(url.searchParams.get('organization')).toBe('org_globex');
  expect(url.searchParams.get('session_transfer_token')).toBe('stt-123');
});

test('buildSessionTransferRedirect - preserves existing query params on the target URL', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  const url = serverClient.buildSessionTransferRedirect('https://app.example.com/auth/login?returnTo=%2Fdashboard', {
    sessionTransferToken: 'stt-123',
    issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
    expiresIn: 60,
  });

  expect(url.searchParams.get('returnTo')).toBe('/dashboard');
  expect(url.searchParams.get('session_transfer_token')).toBe('stt-123');
});

test('buildSessionTransferRedirect - allows http for localhost', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  const url = serverClient.buildSessionTransferRedirect('http://localhost:3000/auth/login', {
    sessionTransferToken: 'stt-123',
    issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
    expiresIn: 60,
  });

  expect(url.searchParams.get('session_transfer_token')).toBe('stt-123');
});

test('buildSessionTransferRedirect - allows http for the 127.0.0.1 loopback address', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  const url = serverClient.buildSessionTransferRedirect('http://127.0.0.1:3000/auth/login', {
    sessionTransferToken: 'stt-123',
    issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
    expiresIn: 60,
  });

  expect(url.searchParams.get('session_transfer_token')).toBe('stt-123');
});

test('buildSessionTransferRedirect - allows http for the [::1] IPv6 loopback address', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  const url = serverClient.buildSessionTransferRedirect('http://[::1]:3000/auth/login', {
    sessionTransferToken: 'stt-123',
    issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
    expiresIn: 60,
  });

  expect(url.searchParams.get('session_transfer_token')).toBe('stt-123');
});

test('buildSessionTransferRedirect - rejects a non-https target (token leak protection)', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  expect(() =>
    serverClient.buildSessionTransferRedirect('http://app.example.com/auth/login', {
      sessionTransferToken: 'stt-123',
      issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
      expiresIn: 60,
    })
  ).toThrowError(InvalidConfigurationError);
});

test('buildSessionTransferRedirect - rejects a non-absolute target URL', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  expect(() =>
    serverClient.buildSessionTransferRedirect('/auth/login', {
      sessionTransferToken: 'stt-123',
      issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
      expiresIn: 60,
    })
  ).toThrowError(InvalidConfigurationError);
});

test('buildSessionTransferRedirect - rejects a blank organization', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  expect(() =>
    serverClient.buildSessionTransferRedirect(
      'https://app.example.com/auth/login',
      { sessionTransferToken: 'stt-123', issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE, expiresIn: 60 },
      { organization: '   ' }
    )
  ).toThrowError(OrganizationValidationError);
});

test('buildSessionTransferRedirect - rejects a blank target URL', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
  });

  expect(() =>
    serverClient.buildSessionTransferRedirect('   ', {
      sessionTransferToken: 'stt-123',
      issuedTokenType: SESSION_TRANSFER_TOKEN_TYPE,
      expiresIn: 60,
    })
  ).toThrowError(MissingRequiredArgumentError);
});

// ─── Enterprise Connect ────────────────────────────────────────────────────────

test('enterpriseConnect - should not require stateStore when enterpriseConnect is true', () => {
  expect(
    () =>
      new ServerClient({
        domain,
        clientId: '<client_id>',
        clientSecret: '<client_secret>',
        enterpriseConnect: true,
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      })
  ).not.toThrow();
});

test('enterpriseConnect - should throw when stateStore is missing without enterpriseConnect', () => {
  expect(
    () =>
      new ServerClient({
        domain,
        clientId: '<client_id>',
        clientSecret: '<client_secret>',
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      } as unknown as ConstructorParameters<typeof ServerClient>[0])
  ).toThrowError(MissingRequiredArgumentError);
});

test('enterpriseConnect - should construct when domain is a resolver function', () => {
  expect(
    () =>
      new ServerClient({
        domain: vi.fn().mockResolvedValue(domain),
        clientId: '<client_id>',
        clientSecret: '<client_secret>',
        enterpriseConnect: true,
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      })
  ).not.toThrow();
});

describe('enterpriseConnect - resolver mode', () => {
  const brandA = 'login.brand-a.com';
  const brandB = 'login.brand-b.com';

  const useDiscoveryFor = (...domains: string[]) =>
    server.use(
      ...domains.map((d) =>
        http.get(`https://${d}/.well-known/openid-configuration`, () =>
          HttpResponse.json({
            issuer: `https://${d}/`,
            authorization_endpoint: `https://${d}/authorize`,
            token_endpoint: `https://${d}/oauth/token`,
            end_session_endpoint: `https://${d}/logout`,
            jwks_uri: `https://${d}/.well-known/jwks.json`,
          })
        )
      )
    );

  const brandResolver = (storeOptions?: { host: string }) =>
    Promise.resolve(storeOptions?.host === 'brand-b.com' ? brandB : brandA);

  const createClient = (transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() }) =>
    new ServerClient<{ host: string }>({
      domain: brandResolver,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enterpriseConnect: true,
      discoveryCache: { ttl: 0 },
      authorizationParams: { redirect_uri: '/callback' },
      transactionStore,
    });

  test('startEnterpriseLogin runs WebFinger and /authorize against the domain resolved for each request', async () => {
    useDiscoveryFor(brandA, brandB);
    const isFederatedSpy = vi.spyOn(Auth0AuthJs, 'isFederatedDomain').mockResolvedValue(true);
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = createClient(transactionStore);

    const urlA = await serverClient.startEnterpriseLogin({ email: 'jane@acme.com' }, { host: 'brand-a.com' });
    const urlB = await serverClient.startEnterpriseLogin({ email: 'jane@acme.com' }, { host: 'brand-b.com' });

    expect(isFederatedSpy).toHaveBeenNthCalledWith(1, brandA, 'acme.com', expect.any(Object));
    expect(isFederatedSpy).toHaveBeenNthCalledWith(2, brandB, 'acme.com', expect.any(Object));
    expect(urlA!.host).toBe(brandA);
    expect(urlA!.pathname).toBe('/authorize');
    expect(urlA!.searchParams.get('login_hint')).toBe('jane@acme.com');
    expect(urlB!.host).toBe(brandB);
    expect(urlB!.searchParams.get('login_hint')).toBe('jane@acme.com');
    expect(transactionStore.set).toHaveBeenNthCalledWith(
      1,
      expect.any(String),
      expect.objectContaining({ domain: brandA }),
      false,
      { host: 'brand-a.com' }
    );
    expect(transactionStore.set).toHaveBeenNthCalledWith(
      2,
      expect.any(String),
      expect.objectContaining({ domain: brandB }),
      false,
      { host: 'brand-b.com' }
    );

    isFederatedSpy.mockRestore();
  });

  test('startEnterpriseLogin sends the redirect_uri of each call, so each brand gets its own callback', async () => {
    useDiscoveryFor(brandA, brandB);
    const isFederatedSpy = vi.spyOn(Auth0AuthJs, 'isFederatedDomain').mockResolvedValue(true);
    const serverClient = createClient();

    const urlA = await serverClient.startEnterpriseLogin(
      { email: 'jane@acme.com', authorizationParams: { redirect_uri: 'https://brand-a.com/callback' } },
      { host: 'brand-a.com' }
    );
    const urlB = await serverClient.startEnterpriseLogin(
      { email: 'jane@acme.com', authorizationParams: { redirect_uri: 'https://brand-b.com/callback' } },
      { host: 'brand-b.com' }
    );

    expect(urlA!.host).toBe(brandA);
    expect(urlA!.searchParams.get('redirect_uri')).toBe('https://brand-a.com/callback');
    expect(urlB!.host).toBe(brandB);
    expect(urlB!.searchParams.get('redirect_uri')).toBe('https://brand-b.com/callback');
    isFederatedSpy.mockRestore();
  });

  test('startEnterpriseLogin forwards authorizationParams, but login_hint is always the email', async () => {
    useDiscoveryFor(brandA);
    const isFederatedSpy = vi.spyOn(Auth0AuthJs, 'isFederatedDomain').mockResolvedValue(true);
    const serverClient = createClient();

    const url = await serverClient.startEnterpriseLogin(
      { email: 'jane@acme.com', authorizationParams: { audience: '<audience>', login_hint: 'other@evil.com' } },
      { host: 'brand-a.com' }
    );

    expect(url!.searchParams.get('audience')).toBe('<audience>');
    expect(url!.searchParams.get('login_hint')).toBe('jane@acme.com');
    // Without a redirect_uri in the call, the client's is used, as before.
    expect(url!.searchParams.get('redirect_uri')).toBe('/callback');
    isFederatedSpy.mockRestore();
  });

  test('startEnterpriseLogin resolves the domain once, so WebFinger and /authorize use the same one', async () => {
    useDiscoveryFor(brandA, brandB);
    const isFederatedSpy = vi.spyOn(Auth0AuthJs, 'isFederatedDomain').mockResolvedValue(true);
    // A resolver that returns another domain on each call.
    const domains = [brandA, brandB];
    const resolver = vi.fn(() => Promise.resolve(domains.shift() ?? brandB));
    const serverClient = new ServerClient({
      domain: resolver,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enterpriseConnect: true,
      discoveryCache: { ttl: 0 },
      authorizationParams: { redirect_uri: '/callback' },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    });

    const url = await serverClient.startEnterpriseLogin({ email: 'jane@acme.com' });

    expect(resolver).toHaveBeenCalledTimes(1);
    expect(isFederatedSpy).toHaveBeenCalledWith(brandA, 'acme.com', expect.any(Object));
    expect(url!.host).toBe(brandA);
    isFederatedSpy.mockRestore();
  });

  test("completeInteractiveLogin exchanges the code against the transaction's domain", async () => {
    // The resolver points at a domain with no mock handlers, so the exchange only succeeds
    // when it uses the domain saved in the transaction (the default, fully-mocked `domain`).
    const domainResolver = vi.fn().mockResolvedValue('unmocked.brand.com');
    const transactionStore = {
      get: vi.fn().mockResolvedValue({ codeVerifier: '<code_verifier>', domain }),
      set: vi.fn(),
      delete: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain: domainResolver,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enterpriseConnect: true,
      transactionStore,
    });

    const result = await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(result.idTokenClaims).toBeDefined();
    expect(result.user).toBeDefined();
    expect(domainResolver).not.toHaveBeenCalled();
    expect(transactionStore.delete).toHaveBeenCalled();
  });

  test('logout builds a federated logout URL on the domain resolved for the request', async () => {
    useDiscoveryFor(brandA, brandB);
    const serverClient = createClient();

    const urlA = await serverClient.logout({ returnTo: '/logged-out' }, { host: 'brand-a.com' });
    const urlB = await serverClient.logout({ returnTo: '/logged-out' }, { host: 'brand-b.com' });

    expect(urlA.host).toBe(brandA);
    expect(urlA.pathname).toBe('/logout');
    expect(urlA.searchParams.get('federated')).toBe('');
    expect(urlA.searchParams.get('post_logout_redirect_uri')).toBe('/logged-out');
    expect(urlB.host).toBe(brandB);
    expect(urlB.searchParams.get('federated')).toBe('');
  });

  test('authClient getter still throws (static-domain only)', () => {
    const serverClient = createClient();

    expect(() => serverClient.authClient).toThrowError(InvalidConfigurationError);
  });
});

test('enterpriseConnect - should warn when offline_access scope is set', () => {
  const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

  new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    authorizationParams: { scope: 'openid offline_access' },
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  expect(warnSpy).toHaveBeenCalledWith(
    expect.stringContaining('offline_access')
  );
  warnSpy.mockRestore();
});

test('enterpriseConnect - should warn when static organization is set via options', () => {
  const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

  new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    organization: 'org_123',
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  expect(warnSpy).toHaveBeenCalledWith(
    expect.stringContaining('organization')
  );
  warnSpy.mockRestore();
});

test('enterpriseConnect - should warn when static organization is set via authorizationParams', () => {
  const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

  new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    authorizationParams: { organization: 'org_456' },
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  expect(warnSpy).toHaveBeenCalledWith(
    expect.stringContaining('organization')
  );
  warnSpy.mockRestore();
});

test('enterpriseConnect - blocked methods should throw EnterpriseConnectNotSupportedError', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  const blockedMethods = [
    'startLinkUser',
    'completeLinkUser',
    'startUnlinkUser',
    'completeUnlinkUser',
    'loginBackchannel',
    'startPasswordless',
    'completePasswordless',
    'completePasswordlessMagicLink',
    'getUser',
    'getSession',
    'getAccessToken',
    'getAccessTokenForConnection',
    'revokeRefreshToken',
    'loginWithCustomTokenExchange',
    'requestSessionTransferToken',
    'buildSessionTransferRedirect',
  ];

  for (const method of blockedMethods) {
    expect(() => (serverClient as unknown as Record<string, () => unknown>)[method]!()).toThrowError(EnterpriseConnectNotSupportedError);
  }
});

test('enterpriseConnect - blocked getters should throw EnterpriseConnectNotSupportedError', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  const blockedGetters = ['mfa', 'passkey', 'database'];

  for (const getter of blockedGetters) {
    expect(() => (serverClient as unknown as Record<string, unknown>)[getter]).toThrowError(EnterpriseConnectNotSupportedError);
  }
});

test('enterpriseConnect - allowed getter authClient should not throw', () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  expect(() => serverClient.authClient).not.toThrow();
  expect(serverClient.authClient).toBeInstanceOf(AuthClient);
});

test('enterpriseConnect - startInteractiveLogin should work in EC mode', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    authorizationParams: { redirect_uri: '/callback' },
    transactionStore: mockTransactionStore,
  });

  const url = await serverClient.startInteractiveLogin();

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/authorize');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('redirect_uri')).toBe('/callback');
});

test('enterpriseConnect - startEnterpriseLogin should return URL when domain is federated', async () => {
  const isFederatedSpy = vi.spyOn(Auth0AuthJs, 'isFederatedDomain').mockResolvedValue(true);

  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    authorizationParams: { redirect_uri: '/callback' },
    transactionStore: mockTransactionStore,
  });

  const url = await serverClient.startEnterpriseLogin({ email: 'user@acme.com' });

  expect(url).not.toBeNull();
  expect(url!.searchParams.get('login_hint')).toBe('user@acme.com');
  expect(isFederatedSpy).toHaveBeenCalledWith(domain, 'acme.com', expect.any(Object));

  isFederatedSpy.mockRestore();
});

test('enterpriseConnect - startEnterpriseLogin should return null when domain is not federated', async () => {
  const isFederatedSpy = vi.spyOn(Auth0AuthJs, 'isFederatedDomain').mockResolvedValue(false);

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    authorizationParams: { redirect_uri: '/callback' },
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  const result = await serverClient.startEnterpriseLogin({ email: 'user@unknown.com' });

  expect(result).toBeNull();
  isFederatedSpy.mockRestore();
});

test('enterpriseConnect - startEnterpriseLogin should return null when email has no domain part', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    authorizationParams: { redirect_uri: '/callback' },
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  const result = await serverClient.startEnterpriseLogin({ email: 'nodomain' });

  expect(result).toBeNull();
});

test('enterpriseConnect - startEnterpriseLogin should pass returnTo as appState', async () => {
  const isFederatedSpy = vi.spyOn(Auth0AuthJs, 'isFederatedDomain').mockResolvedValue(true);

  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    authorizationParams: { redirect_uri: '/callback' },
    transactionStore: mockTransactionStore,
  });

  await serverClient.startEnterpriseLogin({ email: 'user@acme.com', returnTo: '/dashboard' });

  expect(mockTransactionStore.set).toHaveBeenCalledWith(
    expect.any(String),
    expect.objectContaining({ appState: { returnTo: '/dashboard' } }),
    false,
    undefined
  );

  isFederatedSpy.mockRestore();
});

test('enterpriseConnect - completeInteractiveLogin should return idTokenClaims and user without writing stateStore', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };
  const nullStateStoreSpy = vi.spyOn(NullStateStore.prototype, 'set');

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: mockTransactionStore,
  });

  mockTransactionStore.get.mockResolvedValue({
    codeVerifier: '<code_verifier>',
    appState: { returnTo: '/home' },
  });

  const result = await serverClient.completeInteractiveLogin<{ returnTo: string }>(
    new URL(`https://${domain}?code=123`)
  );

  expect(result.idTokenClaims).toBeDefined();
  expect(result.user).toBeDefined();
  expect(result.appState?.returnTo).toBe('/home');
  expect(nullStateStoreSpy).not.toHaveBeenCalled();
  nullStateStoreSpy.mockRestore();
});

test('enterpriseConnect - completeInteractiveLogin should delete the transaction', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: mockTransactionStore,
  });

  mockTransactionStore.get.mockResolvedValue({
    codeVerifier: '<code_verifier>',
  });

  await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

  expect(mockTransactionStore.delete).toHaveBeenCalled();
});

describe('enterpriseConnect - completeInteractiveLogin applies the session_expiry check', () => {
  const iat = Math.floor(Date.now() / 1000);
  let spies: { mockRestore: () => void }[] = [];

  // The ceiling is also compared with the current time, so the clock is pinned to `iat` unless a test moves it.
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(iat * 1000);
  });

  afterEach(() => {
    vi.useRealTimers();
    spies.forEach((spy) => spy.mockRestore());
    spies = [];
  });

  const setup = (claims: Record<string, unknown>) => {
    const mockTransactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    mockTransactionStore.get.mockResolvedValue({ codeVerifier: '<code_verifier>', domain });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enterpriseConnect: true,
      transactionStore: mockTransactionStore,
    });

    const tokenResponse = new TokenResponse(
      accessToken,
      iat + 500,
      '<id_token>',
      undefined,
      '<scope>',
      asIdTokenClaims({ sub: 'user_123', iat, exp: iat + 500, ...claims })
    );
    const nullStateStoreSpy = vi.spyOn(NullStateStore.prototype, 'set');
    spies.push(vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(tokenResponse), nullStateStoreSpy);

    const login = () => serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));
    return { login, mockTransactionStore, nullStateStoreSpy };
  };

  test.each([
    ['there is no session_expiry', {}],
    ['session_expiry is in the future', { session_expiry: iat + 3600 }],
    ['session_expiry is just past the 30 second leeway', { session_expiry: iat + 31 }],
    // An iat in milliseconds is not trusted; the check falls back to now, so it does not lock the user out.
    ['iat is in milliseconds and session_expiry is in the future', { iat: iat * 1000, session_expiry: iat + 3600 }],
  ])('returns the login when %s', async (_, claims) => {
    const { login } = setup(claims);

    const result = await login();

    expect(result.user?.sub).toBe('user_123');
  });

  test.each([
    ['at iat', iat],
    ['before iat', iat - 60],
    ['within the 30 second leeway', iat + 30],
  ])('throws SessionExpiredError when session_expiry is %s, and saves nothing', async (_, sessionExpiry) => {
    const { login, mockTransactionStore, nullStateStoreSpy } = setup({ session_expiry: sessionExpiry });

    await expect(login()).rejects.toBeInstanceOf(SessionExpiredError);

    // The spent transaction is deleted before the check, as on the other path.
    expect(mockTransactionStore.delete).toHaveBeenCalled();
    expect(nullStateStoreSpy).not.toHaveBeenCalled();
  });

  test('throws SessionExpiredError against iat even when the ceiling is still ahead of the clock', async () => {
    // The ceiling is in the future for the clock, but within the leeway of iat: the session is born expired.
    const { login, nullStateStoreSpy } = setup({ session_expiry: iat + 10 });
    vi.setSystemTime((iat - 100) * 1000);

    await expect(login()).rejects.toBeInstanceOf(SessionExpiredError);
    expect(nullStateStoreSpy).not.toHaveBeenCalled();
  });

  test.each([
    ['after the ceiling', iat + 61],
    ['within the 30 second leeway of the ceiling', iat + 31],
  ])('throws SessionExpiredError when the login completes %s, and saves nothing', async (_, completedAt) => {
    // The ceiling is 60 seconds after iat, so it passes the check against iat.
    const { login, mockTransactionStore, nullStateStoreSpy } = setup({ session_expiry: iat + 60 });
    vi.setSystemTime(completedAt * 1000);

    await expect(login()).rejects.toBeInstanceOf(SessionExpiredError);

    expect(mockTransactionStore.delete).toHaveBeenCalled();
    expect(nullStateStoreSpy).not.toHaveBeenCalled();
  });

  test('returns the login when the ceiling is still ahead at completion', async () => {
    const { login } = setup({ session_expiry: iat + 60 });
    vi.setSystemTime((iat + 29) * 1000);

    expect((await login()).sessionExpiresAt).toBe(iat + 60);
  });

  test('returns the ceiling as sessionExpiresAt, or undefined when there is none', async () => {
    expect((await setup({ session_expiry: iat + 3600 }).login()).sessionExpiresAt).toBe(iat + 3600);
    expect((await setup({}).login()).sessionExpiresAt).toBeUndefined();
  });
});

describe('enterpriseConnect - completeInteractiveLogin returns the issued tokens', () => {
  test.each([
    ['the audience of the transaction', '<audience>', '<audience>'],
    ['the default audience when the transaction has none', undefined, 'default'],
  ])('returns the ID token and the token set under %s, and saves nothing', async (_, audience, expectedAudience) => {
    const mockTransactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    mockTransactionStore.get.mockResolvedValue({ codeVerifier: '<code_verifier>', audience });
    const nullStateStoreSpy = vi.spyOn(NullStateStore.prototype, 'set');

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enterpriseConnect: true,
      transactionStore: mockTransactionStore,
    });

    try {
      const result = await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

      expect(result.idToken).toEqual(expect.any(String));
      expect(result.tokenSet).toEqual({
        audience: expectedAudience,
        accessToken,
        scope: '<scope>',
        expiresAt: expect.any(Number),
        tokenType: 'bearer',
      });
      expect(nullStateStoreSpy).not.toHaveBeenCalled();
    } finally {
      nullStateStoreSpy.mockRestore();
    }
  });

  test('does not return them outside Enterprise Connect mode, where they are stored', async () => {
    const mockTransactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    mockTransactionStore.get.mockResolvedValue({ codeVerifier: '<code_verifier>' });
    const mockStateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: mockTransactionStore,
      stateStore: mockStateStore,
    });

    const result = await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(result).not.toHaveProperty('idToken');
    expect(result).not.toHaveProperty('tokenSet');
    expect(result).not.toHaveProperty('sessionExpiresAt');
    expect(mockStateStore.set).toHaveBeenCalled();
  });
});

test('enterpriseConnect - logout should return URL with federated=true by default', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  const url = await serverClient.logout({ returnTo: '/logged-out' });

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/logout');
  expect(url.searchParams.get('post_logout_redirect_uri')).toBe('/logged-out');
  expect(url.searchParams.get('federated')).toBe('');
});

test('enterpriseConnect - logout passes state to the logout URL and sends no hint', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  const url = await serverClient.logout({ returnTo: '/logged-out', state: '<state>' });

  expect(url.pathname).toBe('/logout');
  expect(url.searchParams.get('state')).toBe('<state>');
  expect(url.searchParams.get('post_logout_redirect_uri')).toBe('/logged-out');
  expect(url.searchParams.get('federated')).toBe('');
  expect(url.searchParams.has('id_token_hint')).toBe(false);
  expect(url.searchParams.has('logout_hint')).toBe(false);
});

test("enterpriseConnect - logout uses /v2/logout for strategy 'v2'", async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  const url = await serverClient.logout({ returnTo: '/logged-out', state: '<state>', strategy: 'v2' });

  expect(url.pathname).toBe('/v2/logout');
  expect(url.searchParams.get('returnTo')).toBe('/logged-out');
  expect(url.searchParams.has('state')).toBe(false);
});

test('enterpriseConnect - logout should respect federated=false override and warn', async () => {
  const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

  try {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      enterpriseConnect: true,
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    });

    const url = await serverClient.logout({ returnTo: '/logged-out', federated: false });

    expect(url.host).toBe(domain);
    expect(url.searchParams.has('federated')).toBe(false);
    expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('federated=false'));
  } finally {
    warnSpy.mockRestore();
  }
});

test('enterpriseConnect - logout should not call stateStore.delete', async () => {
  const nullStateStoreSpy = vi.spyOn(NullStateStore.prototype, 'delete');

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  await serverClient.logout({ returnTo: '/bye' });

  expect(nullStateStoreSpy).not.toHaveBeenCalled();
  nullStateStoreSpy.mockRestore();
});

test('enterpriseConnect - handleBackchannelLogout should no-op in EC mode', async () => {
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
  });

  // Mock verifyLogoutToken so the test does not hit the network.
  const verifySpy = vi
    .spyOn(serverClient.authClient, 'verifyLogoutToken')
    .mockResolvedValue({ sub: 'user_123', sid: 'sid_abc' });

  // Should resolve — NullStateStore.deleteByLogoutToken is a no-op.
  await expect(serverClient.handleBackchannelLogout('fake-token')).resolves.toBeUndefined();

  verifySpy.mockRestore();
});

test('enterpriseConnect - startInteractiveLogin should strip offline_access from scope in EC mode', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    authorizationParams: { redirect_uri: '/callback', scope: 'openid profile email offline_access' },
    transactionStore: mockTransactionStore,
  });

  const url = await serverClient.startInteractiveLogin();

  const scope = url.searchParams.get('scope') ?? '';
  expect(scope).not.toContain('offline_access');
  expect(scope).toContain('openid');
});

test('enterpriseConnect - customTokenExchange should work in EC mode', async () => {
  const mockTransactionStore = {
    get: vi.fn(),
    set: vi.fn(),
    delete: vi.fn(),
  };

  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    enterpriseConnect: true,
    transactionStore: mockTransactionStore,
  });

  // customTokenExchange is allowed — it should not throw EnterpriseConnectNotSupportedError
  // It will fail due to HTTP endpoint, but that confirms it's callable
  await expect(
    serverClient.customTokenExchange({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: '<token>',
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    } as unknown as never)
  ).rejects.not.toThrowError(EnterpriseConnectNotSupportedError);
});

// ========== Section 5: fullResponse option — server-js GROUP-1 ==========
describe('fullResponse option — ServerClient', () => {
  // T-SERVER-01 (D2 regression — CRITICAL)
  test('getAccessToken with fullResponse: true and no audience/scope reaches fullResponse branch', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore: mockStateStore,
    });

    // Session with expired token + refreshToken
    const stateData: StateData = {
      user: { sub: 'user_123' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [
        {
          audience: 'default',
          accessToken: '<old>',
          expiresAt: 0,
          scope: '<scope>',
        },
      ],
      internal: { sid: '<sid>', createdAt: Date.now() },
    };
    mockStateStore.get.mockResolvedValue(stateData);

    const result = await serverClient.getAccessToken({ fullResponse: true });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toMatchObject({ accessToken: expect.any(String) });
    expect(result.data.accessToken).toBeDefined();
    expect(result.response).toBeInstanceOf(Response);
  });

  // T-SERVER-02
  test('getAccessToken with fullResponse: true bypasses cache', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore: mockStateStore,
    });

    // VALID (not expired) tokenSet
    const stateData: StateData = {
      user: { sub: 'user_123' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [
        {
          audience: 'default',
          accessToken: '<cached>',
          expiresAt: Date.now() / 1000 + 9999,
          scope: '<scope>',
        },
      ],
      internal: { sid: '<sid>', createdAt: Date.now() },
    };
    mockStateStore.get.mockResolvedValue(stateData);

    const result = await serverClient.getAccessToken({ fullResponse: true });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data.accessToken).not.toBe('<cached>');
    expect(result.response.status).toBe(200);
  });

  // T-SERVER-03
  test('getAccessTokenForConnection with fullResponse: true returns ApiResponse<ConnectionTokenSet>', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore: mockStateStore,
    });

    const stateData: StateData = {
      user: { sub: 'user_123' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      connections: { conn: { refreshToken: '<conn_rt>' } },
      internal: { sid: '<sid>', createdAt: Date.now() },
    };
    mockStateStore.get.mockResolvedValue(stateData);

    const result = await serverClient.getAccessTokenForConnection({
      connection: 'conn',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.response.status).toBe(200);
  });

  // T-SERVER-04
  test('loginBackchannel with fullResponse: true returns ApiResponse<LoginBackchannelResult>', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore: mockStateStore,
    });

    const result = await serverClient.loginBackchannel({
      loginHint: { sub: 'user_123' },
      bindingMessage: '<binding_message>',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.response.status).toBe(200);
  });

  // T-SERVER-05
  test('completePasswordless with fullResponse: true returns ApiResponse<CompletePasswordlessResult>', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore: mockStateStore,
    });

    const result = await serverClient.completePasswordless({
      connection: 'email',
      email: 'test@example.com',
      verificationCode: '123456',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.response.status).toBe(200);
  });

  // T-SERVER-06
  test('loginWithCustomTokenExchange with fullResponse: true returns ApiResponse<LoginWithCustomTokenExchangeResult>', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore: mockStateStore,
    });

    const result = await serverClient.loginWithCustomTokenExchange({
      subjectToken: '<sub_token>',
      subjectTokenType: 'urn:ietf:params:oauth:token-type:id_token',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.response.status).toBe(200);
  });

  // T-SERVER-07
  test('customTokenExchange with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
        deleteByLogoutToken: vi.fn(),
      },
    });

    const result = await serverClient.customTokenExchange({
      subjectToken: '<sub_token>',
      subjectTokenType: 'urn:ietf:params:oauth:token-type:id_token',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.response.status).toBe(200);
  });

  // Finding #4: the defensive `if (!response)` guard on a fullResponse path
  // throws MissingCapturedResponseError. Force it by having the delegated
  // auth-js call return an envelope whose response is undefined.
  test('loginBackchannel with fullResponse throws MissingCapturedResponseError when no Response captured', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const spy = vi
      .spyOn(serverClient.authClient, 'backchannelAuthentication')
      .mockResolvedValue({
        data: { authorizationDetails: undefined } as unknown as TokenResponse,
        response: undefined as unknown as Response,
      } as unknown as Awaited<ReturnType<AuthClient['backchannelAuthentication']>>);

    await expect(
      serverClient.loginBackchannel({
        loginHint: { sub: 'user_123' },
        bindingMessage: '<binding_message>',
        fullResponse: true,
      })
    ).rejects.toBeInstanceOf(Auth0AuthJs.MissingCapturedResponseError);

    spy.mockRestore();
  });
});

// ========== Section 5b: combined fullResponse + requestOptions ==========
describe('combined fullResponse + requestOptions', () => {
  test('loginBackchannel forwards requestOptions headers when fullResponse is true', async () => {
    let capturedTag: string | null = null;

    server.use(
      http.post(mockOpenIdConfiguration.backchannel_authentication_endpoint, async ({ request }) => {
        capturedTag = request.headers.get('x-request-tag');
        return HttpResponse.json({
          auth_req_id: 'auth_req_combined',
          interval: 0.5,
          expires_in: 60,
        });
      })
    );

    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const result = await serverClient.loginBackchannel(
      {
        loginHint: { sub: 'user_123' },
        bindingMessage: '<binding_message>',
        fullResponse: true,
      },
      undefined,
      { headers: { 'x-request-tag': 'combined-test' } }
    );

    expect(capturedTag).toBe('combined-test');
    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
  });

  test('getAccessToken forwards requestOptions headers when fullResponse is true', async () => {
    let capturedTag: string | null = null;

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        capturedTag = request.headers.get('x-request-tag');
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 60,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );

    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    // Seed an expired token so the method performs a refresh call
    mockStateStore.get.mockResolvedValue({
      user: { sub: 'user_123' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [
        {
          audience: 'default',
          accessToken: '<old>',
          expiresAt: 0,
          scope: '<scope>',
        },
      ],
      internal: { sid: '<sid>', createdAt: Date.now() },
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const result = await serverClient.getAccessToken(
      { fullResponse: true },
      undefined,
      { headers: { 'x-request-tag': 'combined-get-access-token' } }
    );

    expect(capturedTag).toBe('combined-get-access-token');
    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
  });
});

// ========== Section 6: Integration — server-js getAccessToken (RG-3 gate) ==========
describe('RG-3 — getAccessToken({ fullResponse: true }) returns ApiResponse<TokenSet> with live Response', () => {
  test('fullResponse with live Response metadata', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore: mockStateStore,
    });

    const stateData: StateData = {
      user: { sub: 'user_123' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [
        {
          audience: 'default',
          accessToken: '<old>',
          expiresAt: 0,
          scope: '<scope>',
        },
      ],
      internal: { sid: '<sid>', createdAt: Date.now() },
    };
    mockStateStore.get.mockResolvedValue(stateData);

    const result = await serverClient.getAccessToken({ fullResponse: true });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toMatchObject({
      accessToken: expect.any(String),
      expiresAt: expect.any(Number),
      scope: expect.any(String),
    });
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
    expect(result.response.headers.get('content-type')).toMatch(/application\/json/);
    expect(result.response.bodyUsed).toBe(false);
  });
});

// ========== Regression: as const + concurrency ==========
describe('as const regression and concurrency isolation', () => {
  // T-SERVER-AS-CONST-REGRESSION (compile-time overload resolution guard)
  test('getAccessToken with spread options — fullResponse literal triggers envelope overload', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore: mockStateStore,
    });

    const stateData: StateData = {
      user: { sub: 'user_123' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [
        {
          audience: 'default',
          accessToken: '<old>',
          expiresAt: 0,
          scope: '<scope>',
        },
      ],
      internal: { sid: '<sid>', createdAt: Date.now() },
    };
    mockStateStore.get.mockResolvedValue(stateData);

    const base = { audience: 'https://api.example.com' };
    // Inline spread with fullResponse: true literal (NOT extracted to variable) ensures
    // TS infers literal type 'true', triggering ApiResponse<TokenSet> overload.
    const result = await serverClient.getAccessToken({ ...base, fullResponse: true });

    // Typed assertions are load-bearing — they force tsc to prove the envelope overload
    // resolved. If fullResponse is extracted to a variable (const o = { ...base, fullResponse: true }),
    // TS widens to boolean → bare TokenSet overload → result.data/result.response fail to typecheck.
    // This test guards against that regression at COMPILE TIME. Do not add 'as any'.
    expect(result.data).toBeDefined();
    expect(result.response).toBeDefined();
    expect(result.data.accessToken).toBeDefined();
    expect(result.response.status).toBe(200);
  });

  // T-SERVER-CONCURRENCY
  test('concurrent getAccessToken({fullResponse:true}) on 2 different sessions', async () => {
    // Create two separate state stores representing two sessions
    const mockStateStore1 = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const mockStateStore2 = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const stateData1: StateData = {
      user: { sub: 'user_1' },
      idToken: '<id_token_1>',
      refreshToken: '<refresh_token_1>',
      tokenSets: [{ audience: 'default', accessToken: '<old_1>', expiresAt: 0, scope: '<scope>' }],
      internal: { sid: '<sid_1>', createdAt: Date.now() },
    };
    const stateData2: StateData = {
      user: { sub: 'user_2' },
      idToken: '<id_token_2>',
      refreshToken: '<refresh_token_2>',
      tokenSets: [{ audience: 'default', accessToken: '<old_2>', expiresAt: 0, scope: '<scope>' }],
      internal: { sid: '<sid_2>', createdAt: Date.now() },
    };

    mockStateStore1.get.mockResolvedValue(stateData1);
    mockStateStore2.get.mockResolvedValue(stateData2);

    const serverClient1 = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore1,
    });

    const serverClient2 = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore2,
    });

    const [r1, r2] = await Promise.all([
      serverClient1.getAccessToken({ fullResponse: true }),
      serverClient2.getAccessToken({ fullResponse: true }),
    ]);

    expect(r1.response).toBeInstanceOf(Response);
    expect(r2.response).toBeInstanceOf(Response);
    expect(r1.response).not.toBe(r2.response);
    expect(r1.data.accessToken).toBeDefined();
    expect(r2.data.accessToken).toBeDefined();
  });
});

// PHASE 10: Per-Request Options Tests
// ==============================================================================

describe('requestOptions parameter forwarding', () => {
  // The code-exchange tests below spy on `getTokenByCode` purely to observe the trailing
  // requestOptions, so the spy has to resolve a token response rather than call through to the
  // network. The result flows into updateStateData, which needs `claims` to seed `user`.
  const codeExchangeResponse = () =>
    new TokenResponse(
      '<access_token>',
      Math.floor(Date.now() / 1000) + 3600,
      '<id_token>',
      '<refresh_token>',
      '<scope>',
      asIdTokenClaims({ sub: 'user_123' })
    );

  // Test A1: startPasswordless — requestOptions forwarded to passwordless.send*
  test('startPasswordless - should forward requestOptions to passwordless.sendSms', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockSignal = new AbortController().signal;
    const mockRequestOptions = { signal: mockSignal, headers: { 'X-Custom': 'value' } };

    // `/passwordless/start` has no MSW handler, so the spy must not call through.
    const spy = vi.spyOn(serverClient.authClient.passwordless, 'sendSms').mockResolvedValue(undefined);

    await serverClient.startPasswordless(
      { connection: 'sms', phoneNumber: '+1234567890' },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({ phoneNumber: '+1234567890' }),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('startPasswordless - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const spy = vi.spyOn(serverClient.authClient.passwordless, 'sendSms').mockResolvedValue(undefined);

    await serverClient.startPasswordless({
      connection: 'sms',
      phoneNumber: '+1234567890',
    });

    expect(spy).toHaveBeenCalled();
    spy.mockRestore();
  });

  test('startPasswordless - should forward requestOptions to passwordless.sendEmail (OTP)', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { headers: { 'X-Custom': 'value' } };
    const spy = vi.spyOn(serverClient.authClient.passwordless, 'sendEmail').mockResolvedValue(undefined);

    await serverClient.startPasswordless(
      { connection: 'email', email: 'user@example.com', send: 'code' },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({ email: 'user@example.com', send: 'code' }),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  // Test A2: completeInteractiveLogin — requestOptions forwarded to getTokenByCode
  test('completeInteractiveLogin - should forward requestOptions to getTokenByCode', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    mockTransactionStore.get.mockResolvedValue({
      codeVerifier: 'test-verifier',
      organization: 'org1',
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: mockTransactionStore,
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByCode').mockResolvedValue(codeExchangeResponse());

    const callbackUrl = new URL('https://example.com/callback?code=auth-code&state=state-123');

    await serverClient.completeInteractiveLogin(callbackUrl, undefined, mockRequestOptions);

    // Assert by reference rather than toHaveBeenCalledWith: the asymmetric
    // matcher makes vitest inspect the URL arg, and Deno's URL custom-inspect
    // throws during that formatting (runtime-deno CI). Reference checks avoid it.
    expect(spy).toHaveBeenCalledTimes(1);
    const call = spy.mock.calls[0]!;
    expect(call[0]).toBe(callbackUrl);
    expect(typeof call[1]).toBe('object');
    expect(call[2]).toBe(mockRequestOptions);

    spy.mockRestore();
  });

  test('completeInteractiveLogin - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    mockTransactionStore.get.mockResolvedValue({
      codeVerifier: 'test-verifier',
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: mockTransactionStore,
      stateStore: mockStateStore,
    });

    const spy = vi.spyOn(serverClient.authClient, 'getTokenByCode').mockResolvedValue(codeExchangeResponse());
    const callbackUrl = new URL('https://example.com/callback?code=auth-code&state=state-123');

    await serverClient.completeInteractiveLogin(callbackUrl);

    expect(spy).toHaveBeenCalled();
    spy.mockRestore();
  });

  // Test A3: completeLinkUser — requestOptions forwarded through to completeInteractiveLogin
  test('completeLinkUser - should forward requestOptions through to completeInteractiveLogin', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    mockTransactionStore.get.mockResolvedValue({
      codeVerifier: 'test-verifier',
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: mockTransactionStore,
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { headers: { 'X-Custom': 'value' } };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByCode').mockResolvedValue(codeExchangeResponse());

    const callbackUrl = new URL('https://example.com/callback?code=auth-code&state=state-123');

    await serverClient.completeLinkUser(callbackUrl, undefined, mockRequestOptions);

    // Reference assert (see completeInteractiveLogin note re: Deno URL inspect).
    expect(spy).toHaveBeenCalledTimes(1);
    const call = spy.mock.calls[0]!;
    expect(call[0]).toBe(callbackUrl);
    expect(typeof call[1]).toBe('object');
    expect(call[2]).toBe(mockRequestOptions);

    spy.mockRestore();
  });

  test('completeLinkUser - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    mockTransactionStore.get.mockResolvedValue({
      codeVerifier: 'test-verifier',
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: mockTransactionStore,
      stateStore: mockStateStore,
    });

    const spy = vi.spyOn(serverClient.authClient, 'getTokenByCode').mockResolvedValue(codeExchangeResponse());

    const result = await serverClient.completeLinkUser(new URL('https://example.com/callback?code=auth-code'));

    expect(result).toHaveProperty('appState');
    spy.mockRestore();
  });

  // Test A4: completeUnlinkUser — requestOptions forwarded through to completeInteractiveLogin
  test('completeUnlinkUser - should forward requestOptions through to completeInteractiveLogin', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    mockTransactionStore.get.mockResolvedValue({
      codeVerifier: 'test-verifier',
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: mockTransactionStore,
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByCode').mockResolvedValue(codeExchangeResponse());

    const callbackUrl = new URL('https://example.com/callback?code=auth-code&state=state-123');

    await serverClient.completeUnlinkUser(callbackUrl, undefined, mockRequestOptions);

    // Reference assert (see completeInteractiveLogin note re: Deno URL inspect).
    expect(spy).toHaveBeenCalledTimes(1);
    const call = spy.mock.calls[0]!;
    expect(call[0]).toBe(callbackUrl);
    expect(typeof call[1]).toBe('object');
    expect(call[2]).toBe(mockRequestOptions);

    spy.mockRestore();
  });

  test('completeUnlinkUser - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    mockTransactionStore.get.mockResolvedValue({
      codeVerifier: 'test-verifier',
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: mockTransactionStore,
      stateStore: mockStateStore,
    });

    const spy = vi.spyOn(serverClient.authClient, 'getTokenByCode').mockResolvedValue(codeExchangeResponse());

    const result = await serverClient.completeUnlinkUser(new URL('https://example.com/callback?code=auth-code'));

    expect(result).toHaveProperty('appState');
    spy.mockRestore();
  });

  // Test A5: loginBackchannel — requestOptions forwarded to backchannelAuthentication
  test('loginBackchannel - should forward requestOptions to backchannelAuthentication', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { headers: { 'X-Custom': 'value' } };
    const spy = vi.spyOn(serverClient.authClient, 'backchannelAuthentication');

    await serverClient.loginBackchannel(
      { bindingMessage: 'Login to app', loginHint: { sub: '<sub>' } },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.any(Object),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('loginBackchannel - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const result = await serverClient.loginBackchannel({
      bindingMessage: 'Login to app',
      loginHint: { sub: '<sub>' },
    });

    expect(result).toHaveProperty('authorizationDetails');
  });

  // Test A6: completePasswordless — requestOptions forwarded to getTokenBy*
  test('completePasswordless - should forward requestOptions to getTokenByPasswordlessSms', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByPasswordlessSms');

    await serverClient.completePasswordless(
      { connection: 'sms', phoneNumber: '+1234567890', verificationCode: '123456' },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.any(Object),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('completePasswordless - should forward requestOptions to getTokenByPasswordlessEmail', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { headers: { 'X-Custom': 'value' } };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByPasswordlessEmail');

    await serverClient.completePasswordless(
      { connection: 'email', email: 'user@example.com', verificationCode: '123456' },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.any(Object),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('completePasswordless - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const result = await serverClient.completePasswordless({
      connection: 'sms',
      phoneNumber: '+1234567890',
      verificationCode: '123456',
    });

    expect(result).toBeDefined();
  });

  // Test A7: completePasswordlessMagicLink — requestOptions forwarded to getTokenByMagicLinkCode
  test('completePasswordlessMagicLink - should forward requestOptions to getTokenByMagicLinkCode', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    mockTransactionStore.get.mockResolvedValue({
      state: 'magic-state-123',
      domain,
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: mockTransactionStore,
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByMagicLinkCode');

    const magicLinkUrl = new URL('https://example.com/callback?code=xyz&state=magic-state-123');

    await serverClient.completePasswordlessMagicLink(magicLinkUrl, undefined, mockRequestOptions);

    // Reference assert (see completeInteractiveLogin note re: Deno URL inspect).
    expect(spy).toHaveBeenCalledTimes(1);
    const call = spy.mock.calls[0]!;
    expect(call[0]).toBe(magicLinkUrl);
    expect(typeof call[1]).toBe('object');
    expect(call[2]).toBe(mockRequestOptions);

    spy.mockRestore();
  });

  test('completePasswordlessMagicLink - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const mockTransactionStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
    };

    mockTransactionStore.get.mockResolvedValue({
      state: 'magic-state-123',
      domain,
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: mockTransactionStore,
      stateStore: mockStateStore,
    });

    const magicLinkUrl = new URL('https://example.com/callback?code=xyz&state=magic-state-123');

    const result = await serverClient.completePasswordlessMagicLink(magicLinkUrl);

    expect(result).toBeDefined();
  });

  // Test A8: getAccessToken — requestOptions forwarded on cache-miss only
  test('getAccessToken - should forward requestOptions to getTokenByRefreshToken on cache-miss', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    // An expired token set for the requested audience forces the refresh-token path.
    mockStateStore.get.mockResolvedValue({
      user: { sub: 'user_123' },
      refreshToken: 'refresh-token-123',
      tokenSets: [
        {
          audience: 'api',
          accessToken: 'old-token',
          expiresAt: Math.floor(Date.now() / 1000) - 3600,
          scope: '<scope>',
        },
      ],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByRefreshToken');

    await serverClient.getAccessToken({ audience: 'api' }, undefined, mockRequestOptions);

    expect(spy).toHaveBeenCalledWith(
      expect.any(Object),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('getAccessToken - should NOT forward requestOptions to getTokenByRefreshToken on cache-hit', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    // A still-valid token set for the requested audience is returned straight from the session.
    const futureExpiresAt = Math.floor(Date.now() / 1000) + 3600;
    mockStateStore.get.mockResolvedValue({
      user: { sub: 'user_123' },
      refreshToken: 'refresh-token-123',
      tokenSets: [
        {
          audience: 'api',
          accessToken: 'valid-token',
          expiresAt: futureExpiresAt,
          scope: '<scope>',
        },
      ],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByRefreshToken');

    const result = await serverClient.getAccessToken({ audience: 'api' }, undefined, mockRequestOptions);

    expect(spy).not.toHaveBeenCalled();
    expect(result.accessToken).toBe('valid-token');

    spy.mockRestore();
  });

  test('getAccessToken - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const futureExpiresAt = Math.floor(Date.now() / 1000) + 3600;
    mockStateStore.get.mockResolvedValue({
      user: { sub: 'user_123' },
      tokenSets: [
        {
          audience: 'default',
          accessToken: 'token',
          expiresAt: futureExpiresAt,
          refreshToken: 'refresh-token',
        },
      ],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const result = await serverClient.getAccessToken();

    expect(result.accessToken).toBe('token');
  });

  // Test A9: getAccessTokenForConnection — requestOptions forwarded to getTokenForConnection
  test('getAccessTokenForConnection - should forward requestOptions to getTokenForConnection', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    mockStateStore.get.mockResolvedValue({
      accessToken: 'token',
      refreshToken: 'refresh-token',
      domain,
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { headers: { 'X-Custom': 'value' } };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenForConnection');

    await serverClient.getAccessTokenForConnection(
      { connection: 'Username-Password-Authentication' },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.any(Object),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('getAccessTokenForConnection - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    mockStateStore.get.mockResolvedValue({
      accessToken: 'token',
      refreshToken: 'refresh-token',
      domain,
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const result = await serverClient.getAccessTokenForConnection({
      connection: 'Username-Password-Authentication',
    });

    expect(result).toBeDefined();
  });

  // Test A10: revokeRefreshToken — requestOptions forwarded to revokeToken
  test('revokeRefreshToken - should forward requestOptions to revokeToken', async () => {
    // Setup revocation endpoint mocks
    const revocationEndpoint = `https://${domain}/oauth/revoke`;
    server.use(
      http.get(`https://${domain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({ ...mockOpenIdConfiguration, revocation_endpoint: revocationEndpoint })
      ),
      http.post(revocationEndpoint, () => new HttpResponse(null, { status: 200 }))
    );

    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    mockStateStore.get.mockResolvedValue({
      user: { sub: 'user_123' },
      refreshToken: 'refresh-token-123',
      tokenSets: [],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    });

    const serverClient = new ServerClient({
      // The discovery cache is shared process-wide and other tests publish a different
      // `revocation_endpoint` for this domain, so opt out of it to guarantee the handler
      // installed above is the one used. Same reason as the `revokeRefreshToken` suite.
      discoveryCache: { ttl: 0 },
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'revokeToken');

    await serverClient.revokeRefreshToken({}, undefined, mockRequestOptions);

    expect(spy).toHaveBeenCalledWith(
      expect.any(Object),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('revokeRefreshToken - should work without requestOptions', async () => {
    // Setup revocation endpoint mocks
    const revocationEndpoint = `https://${domain}/oauth/revoke`;
    server.use(
      http.get(`https://${domain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({ ...mockOpenIdConfiguration, revocation_endpoint: revocationEndpoint })
      ),
      http.post(revocationEndpoint, () => new HttpResponse(null, { status: 200 }))
    );

    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    mockStateStore.get.mockResolvedValue({
      user: { sub: 'user_123' },
      refreshToken: 'refresh-token-123',
      tokenSets: [],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    });

    const serverClient = new ServerClient({
      // See the sibling test: bypass the shared discovery cache so the `revocation_endpoint`
      // from the handler above is the one used.
      discoveryCache: { ttl: 0 },
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    await serverClient.revokeRefreshToken({});

    expect(mockStateStore.get).toHaveBeenCalled();
  });

  // Test A11: logout — requestOptions forwarded ONLY to revoke path, NOT buildLogoutUrl
  test('logout - should forward requestOptions to revokeRefreshToken in static mode', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const revokeRefreshTokenSpy = vi.spyOn(serverClient, 'revokeRefreshToken');

    await serverClient.logout({ returnTo: 'https://example.com' }, undefined, mockRequestOptions);

    expect(revokeRefreshTokenSpy).toHaveBeenCalledWith(
      {},
      undefined,
      mockRequestOptions
    );

    revokeRefreshTokenSpy.mockRestore();
  });

  test('logout - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const url = await serverClient.logout({ returnTo: 'https://example.com' });

    expect(url).toBeInstanceOf(URL);
  });

  // Test A12: loginWithCustomTokenExchange — requestOptions forwarded to exchangeToken
  test('loginWithCustomTokenExchange - should forward requestOptions to exchangeToken', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'exchangeToken');

    await serverClient.loginWithCustomTokenExchange(
      { subjectToken: 'jwt-token', subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt' },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.any(Object),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('loginWithCustomTokenExchange - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const result = await serverClient.loginWithCustomTokenExchange({
      subjectToken: 'jwt-token',
      subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt',
    });

    expect(result).toHaveProperty('authorizationDetails');
  });

  // Test A13: customTokenExchange — requestOptions forwarded to exchangeToken
  test('customTokenExchange - should forward requestOptions to exchangeToken', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { headers: { 'X-Custom': 'value' } };
    const spy = vi.spyOn(serverClient.authClient, 'exchangeToken');

    await serverClient.customTokenExchange(
      { subjectToken: 'jwt-token', subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt' },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.any(Object),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('customTokenExchange - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const result = await serverClient.customTokenExchange({
      subjectToken: 'jwt-token',
      subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt',
    });

    expect(result).toHaveProperty('accessToken');
  });

  // Test A14: requestSessionTransferToken — requestOptions forwarded ONLY to terminal exchangeToken
  test('requestSessionTransferToken - should forward requestOptions to exchangeToken only', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const idToken = accessToken; // Use generated token from test file setup
    mockStateStore.get.mockResolvedValue({
      user: { sub: 'agent_123' },
      idToken,
      refreshToken: 'refresh-token-123',
      tokenSets: [],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'exchangeToken');

    await serverClient.requestSessionTransferToken(
      { subjectToken: 'jwt-token', subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt' },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({ audience: expect.stringContaining('session_transfer') }),
      mockRequestOptions
    );

    spy.mockRestore();
  });

  test('requestSessionTransferToken - should work without requestOptions', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    const idToken = accessToken; // Use generated token from test file setup
    mockStateStore.get.mockResolvedValue({
      user: { sub: 'agent_123' },
      idToken,
      refreshToken: 'refresh-token-123',
      tokenSets: [],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const result = await serverClient.requestSessionTransferToken({
      subjectToken: 'jwt-token',
      subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt',
    });

    expect(result).toHaveProperty('sessionTransferToken');
  });

  // Regression Tests
  test('storeOptions passthrough - should be unaffected by requestOptions threading', async () => {
    // Mock the passwordless endpoint
    server.use(
      http.post(`https://resolved.example.com/passwordless/start`, () => {
        return HttpResponse.json({ statusCode: 200 });
      })
    );

    const storeOptions = { request: { headers: { host: 'resolver-test.example.com' } } };
    const resolveDomainMock = vi.fn().mockResolvedValue('resolved.example.com');
    const resolverClient = new ServerClient({
      domain: resolveDomainMock,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
    });

    const mockRequestOptions = { signal: new AbortController().signal };

    await resolverClient.startPasswordless(
      { connection: 'sms', phoneNumber: '+1234567890' },
      storeOptions,
      mockRequestOptions
    );

    expect(resolveDomainMock).toHaveBeenCalledWith(storeOptions);
  });

  test('can pass requestOptions while skipping storeOptions using undefined placeholder', async () => {
    const mockStateStore = {
      get: vi.fn(),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };

    // Mock state with refreshToken so the refresh doesn't fail
    mockStateStore.get.mockResolvedValue({
      user: { sub: 'user_123' },
      refreshToken: 'refresh-token', // Required for refresh
      tokenSets: [
        {
          audience: 'api',
          accessToken: 'old-token',
          expiresAt: Math.floor(Date.now() / 1000) - 3600,
        },
      ],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    });

    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore: mockStateStore,
    });

    const mockRequestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByRefreshToken');

    await serverClient.getAccessToken(
      { audience: 'api' },
      undefined,
      mockRequestOptions
    );

    expect(spy).toHaveBeenCalledWith(
      expect.any(Object),
      mockRequestOptions
    );

    spy.mockRestore();
  });
});

describe('database-connection passwordless (session layer)', () => {
  const PASSWORDLESS_GRANT = 'http://auth0.com/oauth/grant-type/passwordless/otp';
  const challengeUrl = `https://${domain}/otp/challenge`;

  let lastChallengeBody: Record<string, unknown> | null;
  let lastOtpForm: URLSearchParams | null;
  let challengeCount: number;

  const newServerClient = (extra?: Record<string, unknown>) =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
      ...extra,
    });

  const mockStores = () => {
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const stateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    stateStore.get.mockResolvedValue(undefined);
    return { transactionStore, stateStore };
  };

  // Capture the /otp/challenge request body; returns an opaque auth_session.
  const captureChallenge = (authSession = '<auth_session>') =>
    server.use(
      http.post(challengeUrl, async ({ request }) => {
        challengeCount += 1;
        lastChallengeBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({ auth_session: authSession });
      })
    );

  // Capture the OTP grant form posted to the token endpoint.
  const captureOtp = (
    respond?: (form: URLSearchParams) => Response | Promise<Response>,
    idTokenClaims?: Record<string, unknown>
  ) =>
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const form = new URLSearchParams(await request.text());
        if (form.get('grant_type') === PASSWORDLESS_GRANT) {
          lastOtpForm = form;
          if (respond) {
            return respond(form);
          }
          return HttpResponse.json({
            access_token: accessToken,
            id_token: await generateToken(domain, 'user_123', '<client_id>', undefined, idTokenClaims),
            expires_in: 86400,
            token_type: 'Bearer',
            scope: form.get('scope') ?? '<scope>',
          });
        }
        return HttpResponse.json({ access_token: accessToken, expires_in: 60, token_type: 'Bearer' });
      })
    );

  beforeEach(() => {
    lastChallengeBody = null;
    lastOtpForm = null;
    challengeCount = 0;
  });

  test('challenge dispatches to email challenge and returns authSession (no session write)', async () => {
    captureChallenge('sess-email');
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ stateStore });

    const result = await serverClient.challengePasswordlessDbConnection({
      email: 'user@example.com',
      connection: 'my-db',
    });

    expect(challengeCount).toBe(1);
    expect(lastChallengeBody).toMatchObject({ email: 'user@example.com', connection: 'my-db' });
    expect(lastChallengeBody!).not.toHaveProperty('phone_number');
    expect(result).toEqual({ authSession: 'sess-email' });
    expect(stateStore.set).not.toHaveBeenCalled();
  });

  test('challenge dispatches to phone challenge when phoneNumber present', async () => {
    captureChallenge('sess-phone');
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ stateStore });

    const result = await serverClient.challengePasswordlessDbConnection({
      phoneNumber: '+14155550100',
      connection: 'my-db',
    });

    expect(lastChallengeBody).toMatchObject({ phone_number: '+14155550100', connection: 'my-db' });
    expect(result).toEqual({ authSession: 'sess-phone' });
    expect(stateStore.set).not.toHaveBeenCalled();
  });

  test('challenge uses the email path when phoneNumber is explicitly undefined', async () => {
    captureChallenge('sess-email-undef');

    const result = await newServerClient().challengePasswordlessDbConnection({
      email: 'user@example.com',
      connection: 'my-db',
      phoneNumber: undefined,
    } as never);

    expect(lastChallengeBody).toMatchObject({ email: 'user@example.com', connection: 'my-db' });
    expect(lastChallengeBody!).not.toHaveProperty('phone_number');
    expect(result).toEqual({ authSession: 'sess-email-undef' });
  });

  test('exchange posts auth_session + otp and persists a fresh session', async () => {
    const idToken = await generateToken(domain, 'user_123', '<client_id>');
    captureOtp(() =>
      HttpResponse.json({
        access_token: accessToken,
        id_token: idToken,
        expires_in: 86400,
        token_type: 'Bearer',
        scope: 'openid profile email offline_access',
      })
    );
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ stateStore });

    await serverClient.completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' });

    expect(lastOtpForm!.get('grant_type')).toBe(PASSWORDLESS_GRANT);
    expect(lastOtpForm!.get('auth_session')).toBe('<auth_session>');
    expect(lastOtpForm!.get('otp')).toBe('123456');
    // Fresh login regenerates the session (removeIfExists = true).
    expect(stateStore.set).toHaveBeenCalledTimes(1);
    expect(stateStore.set.mock.calls[0]![2]).toBe(true);

    // The persisted session carries the user and the tokens the token endpoint returned.
    const persisted = stateStore.set.mock.calls[0]![1] as StateData;
    expect(persisted.user?.sub).toBe('user_123');
    expect(persisted.idToken).toBe(idToken);
    expect(persisted.domain).toBe(domain);
    expect(persisted.tokenSets).toHaveLength(1);
    expect(persisted.tokenSets[0]).toMatchObject({ accessToken, scope: 'openid profile email offline_access' });
  });

  test('exchange adds openid to a caller scope that lacks it', async () => {
    captureOtp();
    await newServerClient().completePasswordlessDbConnection({
      authSession: '<auth_session>',
      otp: '123456',
      scope: 'profile email',
    });

    expect(lastOtpForm!.get('scope')).toBe('openid profile email');
  });

  test('exchange keeps openid as given and does not duplicate it', async () => {
    captureOtp();
    await newServerClient().completePasswordlessDbConnection({
      authSession: '<auth_session>',
      otp: '123456',
      scope: 'profile openid',
    });

    expect(lastOtpForm!.get('scope')).toBe('profile openid');
  });

  test('exchange without a scope requests the default scopes including openid', async () => {
    captureOtp();
    await newServerClient().completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' });

    expect(lastOtpForm!.get('scope')).toBe('openid profile email offline_access');
  });

  test('fullResponse exchange also adds openid', async () => {
    captureOtp();
    await newServerClient().completePasswordlessDbConnection({
      authSession: '<auth_session>',
      otp: '123456',
      scope: 'profile',
      fullResponse: true,
    });

    expect(lastOtpForm!.get('scope')).toBe('openid profile');
  });

  test('session-expiry ceiling is stamped when the tenant configures a policy', async () => {
    const iat = Math.floor(Date.now() / 1000);
    const sessionExpiry = iat + 3600;
    captureOtp(undefined, { sub: 'user_123', session_expiry: sessionExpiry });
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ stateStore });

    await serverClient.completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' });

    const persisted = stateStore.set.mock.calls[0]![1] as StateData;
    expect(persisted.sessionExpiresAt).toBe(sessionExpiry);
  });

  test('session is stored under options.audience when given', async () => {
    captureOtp();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ stateStore });

    await serverClient.completePasswordlessDbConnection({
      authSession: '<auth_session>',
      otp: '123456',
      audience: 'https://api.b',
    });

    expect(lastOtpForm!.get('audience')).toBe('https://api.b');
    const persisted = stateStore.set.mock.calls[0]![1] as StateData;
    expect(persisted.tokenSets.map((t) => t.audience)).toEqual(['https://api.b']);
  });

  test('the client-level audience is sent and stored when options.audience is absent', async () => {
    captureOtp();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({
      stateStore,
      authorizationParams: { audience: 'https://api.default' },
    });

    await serverClient.completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' });

    expect(lastOtpForm!.get('audience')).toBe('https://api.default');
    const persisted = stateStore.set.mock.calls[0]![1] as StateData;
    expect(persisted.tokenSets.map((t) => t.audience)).toEqual(['https://api.default']);
  });

  test('options.audience wins over the client-level audience, for the request and the stored session', async () => {
    captureOtp();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({
      stateStore,
      authorizationParams: { audience: 'https://api.default' },
    });

    await serverClient.completePasswordlessDbConnection({
      authSession: '<auth_session>',
      otp: '123456',
      audience: 'https://api.b',
    });

    expect(lastOtpForm!.get('audience')).toBe('https://api.b');
    const persisted = stateStore.set.mock.calls[0]![1] as StateData;
    expect(persisted.tokenSets.map((t) => t.audience)).toEqual(['https://api.b']);
  });

  test('with no audience anywhere, none is sent and the session is labelled default', async () => {
    captureOtp();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({ stateStore });

    await serverClient.completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' });

    expect(lastOtpForm!.has('audience')).toBe(false);
    const persisted = stateStore.set.mock.calls[0]![1] as StateData;
    expect(persisted.tokenSets.map((t) => t.audience)).toEqual(['default']);
  });

  test('fullResponse sends the client-level audience too', async () => {
    captureOtp();
    const { stateStore } = mockStores();
    const serverClient = newServerClient({
      stateStore,
      authorizationParams: { audience: 'https://api.default' },
    });

    await serverClient.completePasswordlessDbConnection({
      authSession: '<auth_session>',
      otp: '123456',
      fullResponse: true,
    });

    expect(lastOtpForm!.get('audience')).toBe('https://api.default');
  });

  test('mfa_required propagates as PasswordlessDbGetTokenError with cause.mfa_token', async () => {
    captureOtp(() =>
      HttpResponse.json({ error: 'mfa_required', error_description: 'MFA required', mfa_token: 'mt-db' }, { status: 403 })
    );

    const error = await newServerClient()
      .completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' })
      .catch((e) => e);

    expect(error).toBeInstanceOf(Auth0AuthJs.PasswordlessDbGetTokenError);
    expect(Auth0AuthJs.isMfaRequiredError(error)).toBe(true);
    if (Auth0AuthJs.isMfaRequiredError(error)) {
      expect(error.cause.mfa_token).toBe('mt-db');
    }
  });

  test('fullResponse returns the raw Response alongside the result', async () => {
    captureOtp();
    const result = await newServerClient().completePasswordlessDbConnection({
      authSession: '<auth_session>',
      otp: '123456',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect((result as { response: Response }).response).toBeInstanceOf(Response);
  });

  test('resolver mode — both methods resolve the domain via storeOptions', async () => {
    captureChallenge('sess-mcd');
    captureOtp();
    const domainResolver = vi.fn().mockResolvedValue(domain);
    const serverClient = newServerClient({ domain: domainResolver });

    const challenge = await serverClient.challengePasswordlessDbConnection(
      { email: 'user@example.com', connection: 'my-db' },
      { ctx: 1 } as never
    );
    expect(challenge).toEqual({ authSession: 'sess-mcd' });

    await serverClient.completePasswordlessDbConnection(
      { authSession: 'sess-mcd', otp: '123456' },
      { ctx: 1 } as never
    );

    // Each method must hand the caller's storeOptions to the resolver, not `undefined`.
    expect(domainResolver).toHaveBeenCalledTimes(2);
    expect(domainResolver).toHaveBeenNthCalledWith(1, { ctx: 1 });
    expect(domainResolver).toHaveBeenNthCalledWith(2, { ctx: 1 });
    expect(lastOtpForm!.get('auth_session')).toBe('sess-mcd');
  });

  test('exchange without a scope uses the client authorizationParams.scope, with openid ensured', async () => {
    captureOtp();
    await newServerClient({
      authorizationParams: { scope: 'profile read:messages' },
    }).completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' });

    expect(lastOtpForm!.get('scope')).toBe('openid profile read:messages');
  });

  test('exchange prefers options.scope over the client authorizationParams.scope', async () => {
    captureOtp();
    await newServerClient({
      authorizationParams: { scope: 'profile read:messages' },
    }).completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456', scope: 'openid email' });

    expect(lastOtpForm!.get('scope')).toBe('openid email');
  });

  test('exchange stores the token with the scope it was requested with', async () => {
    captureOtp();
    const { stateStore } = mockStores();
    await newServerClient({
      stateStore,
      authorizationParams: { scope: 'openid read:messages' },
    }).completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' });

    const persisted = stateStore.set.mock.calls[0]![1] as StateData;
    expect(persisted.tokenSets[0]!.scope).toBe('openid read:messages');
  });

  test('challengePasswordlessDbConnection - should forward requestOptions to challengeWithEmail', async () => {
    captureChallenge();
    const serverClient = newServerClient();
    const requestOptions = { headers: { 'X-Custom': 'value' } };
    const spy = vi.spyOn(serverClient.authClient.passwordless, 'challengeWithEmail');

    await serverClient.challengePasswordlessDbConnection(
      { email: 'user@example.com', connection: 'my-db' },
      undefined,
      requestOptions
    );

    expect(spy).toHaveBeenCalledWith(expect.any(Object), requestOptions);
    spy.mockRestore();
  });

  test('challengePasswordlessDbConnection - should forward requestOptions to challengeWithPhoneNumber', async () => {
    captureChallenge();
    const serverClient = newServerClient();
    const requestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient.passwordless, 'challengeWithPhoneNumber');

    await serverClient.challengePasswordlessDbConnection(
      { phoneNumber: '+14155550100', connection: 'my-db' },
      undefined,
      requestOptions
    );

    expect(spy).toHaveBeenCalledWith(expect.any(Object), requestOptions);
    spy.mockRestore();
  });

  test('completePasswordlessDbConnection - should forward requestOptions to getTokenByPasswordlessDbConnection', async () => {
    captureOtp();
    const serverClient = newServerClient();
    const requestOptions = { headers: { 'X-Custom': 'value' } };
    const spy = vi.spyOn(serverClient.authClient.passwordless, 'getTokenByPasswordlessDbConnection');

    await serverClient.completePasswordlessDbConnection(
      { authSession: '<auth_session>', otp: '123456' },
      undefined,
      requestOptions
    );

    expect(spy).toHaveBeenCalledWith(expect.any(Object), requestOptions);
    spy.mockRestore();
  });

  test('completePasswordlessDbConnection - should forward requestOptions on the fullResponse path', async () => {
    captureOtp();
    const serverClient = newServerClient();
    const requestOptions = { signal: new AbortController().signal };
    const spy = vi.spyOn(serverClient.authClient.passwordless, 'getTokenByPasswordlessDbConnection');

    await serverClient.completePasswordlessDbConnection(
      { authSession: '<auth_session>', otp: '123456', fullResponse: true },
      undefined,
      requestOptions
    );

    expect(spy).toHaveBeenCalledWith(expect.objectContaining({ fullResponse: true }), requestOptions);
    spy.mockRestore();
  });

  test('completePasswordlessDbConnection - passes storeOptions to the state store', async () => {
    captureOtp();
    const { stateStore } = mockStores();
    const storeOptions = { ctx: 1 } as never;

    await newServerClient({ stateStore }).completePasswordlessDbConnection(
      { authSession: '<auth_session>', otp: '123456' },
      storeOptions
    );

    expect(stateStore.get).toHaveBeenCalledWith(expect.any(String), storeOptions);
    expect(stateStore.set).toHaveBeenCalledWith(expect.any(String), expect.any(Object), true, storeOptions);
  });
});

describe('anonymous session clearing', () => {
  const anonymousSessionIdentifier = '__a0_anon';

  const seedAnonymousSession = (store: AnonymousStore) =>
    store.set(anonymousSessionIdentifier, {
      sessionToken: '<anon_session_token>',
      sub: 'anon@2f1c1b7e',
      createdAt: Math.floor(Date.now() / 1000),
      tokenSets: [],
      domain,
    });

  /** An anonymous store whose `delete` always fails, to prove the cleanup is best-effort. */
  const brokenAnonymousStore = (): AnonymousStore => ({
    get: vi.fn().mockResolvedValue(undefined),
    set: vi.fn(),
    delete: vi.fn().mockRejectedValue(new Error('anonymous store is down')),
  });

  const newServerClient = (
    options: {
      anonymousStore?: AnonymousStore;
      clearAnonymousSessionOnLogin?: boolean;
      transactionStore?: TransactionStore;
      stateStore?: StateStore;
      domain?: string | (() => Promise<string>);
    } = {}
  ) =>
    new ServerClient({
      domain: options.domain ?? domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: options.transactionStore ?? new DefaultTransactionStore({ secret: '<secret>' }),
      stateStore: options.stateStore ?? new DefaultStateStore({ secret: '<secret>' }),
      ...(options.anonymousStore && { anonymousStore: options.anonymousStore }),
      ...(options.clearAnonymousSessionOnLogin !== undefined && {
        clearAnonymousSessionOnLogin: options.clearAnonymousSessionOnLogin,
      }),
    });

  const transactionStoreWithCode = () => ({
    get: vi.fn().mockResolvedValue({ codeVerifier: '<code_verifier>' }),
    set: vi.fn(),
    delete: vi.fn(),
  });

  test('completeInteractiveLogin - clears the anonymous session', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore, transactionStore: transactionStoreWithCode() });

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(await serverClient.getUser()).toBeDefined();
    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('completeInteractiveLogin - keeps the anonymous session when clearAnonymousSessionOnLogin is false', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({
      anonymousStore,
      clearAnonymousSessionOnLogin: false,
      transactionStore: transactionStoreWithCode(),
    });

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(await serverClient.getUser()).toBeDefined();
    // The application owns the cleanup now, so the session is still readable after login.
    expect((await serverClient.anonymous.getSession())?.sub).toBe('anon@2f1c1b7e');
  });

  test('completeInteractiveLogin - a failing anonymous store does not fail the login', async () => {
    const anonymousStore = brokenAnonymousStore();
    const serverClient = newServerClient({ anonymousStore, transactionStore: transactionStoreWithCode() });

    await expect(serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`))).resolves.toBeDefined();

    expect(anonymousStore.delete).toHaveBeenCalled();
    // The user session was written before the cleanup ran, so the login stands.
    expect(await serverClient.getUser()).toBeDefined();
  });

  test('completeInteractiveLogin - forwards storeOptions to the anonymous store', async () => {
    const anonymousStore = brokenAnonymousStore();
    anonymousStore.delete = vi.fn();
    const storeOptions = { request: '<request>' } as never;
    const serverClient = newServerClient({ anonymousStore, transactionStore: transactionStoreWithCode() });

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`), storeOptions);

    expect(anonymousStore.delete).toHaveBeenCalledWith(anonymousSessionIdentifier, storeOptions);
  });

  test('loginBackchannel - clears the anonymous session', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore });

    await serverClient.loginBackchannel({ loginHint: { sub: '<sub>' }, bindingMessage: '<binding_message>' });

    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('loginWithCustomTokenExchange - clears the anonymous session', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore });

    await serverClient.loginWithCustomTokenExchange({
      subjectToken: 'external-token-123',
      subjectTokenType: 'urn:acme:legacy-token',
    });

    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('completePasswordless - clears the anonymous session', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore });

    await serverClient.completePasswordless({
      connection: 'email',
      email: 'user@example.com',
      verificationCode: '123456',
    });

    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('completePasswordlessDbConnection - clears the anonymous session', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore });

    await serverClient.completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' });

    expect(await serverClient.getUser()).toBeDefined();
    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('completePasswordlessDbConnection - keeps the anonymous session when clearAnonymousSessionOnLogin is false', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore, clearAnonymousSessionOnLogin: false });

    await serverClient.completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' });

    expect(await serverClient.getUser()).toBeDefined();
    expect((await serverClient.anonymous.getSession())?.sub).toBe('anon@2f1c1b7e');
  });

  test('completePasswordlessDbConnection - a failing anonymous store does not fail the login', async () => {
    const anonymousStore = brokenAnonymousStore();
    const serverClient = newServerClient({ anonymousStore });

    await expect(
      serverClient.completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456' })
    ).resolves.toBeDefined();

    expect(anonymousStore.delete).toHaveBeenCalled();
    expect(await serverClient.getUser()).toBeDefined();
  });

  test('completePasswordlessMagicLink - clears the anonymous session', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const transactionStore = { get: vi.fn().mockResolvedValue({ state: 's1', domain }), set: vi.fn(), delete: vi.fn() };
    const serverClient = newServerClient({ anonymousStore, transactionStore });

    await serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=s1`));

    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('passkey.getToken - clears the anonymous session', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore });

    await serverClient.passkey.getToken({
      authSession: 'auth_session_challenge_123',
      credential: fakePasskeyCredential,
    });

    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('passkey.getToken - keeps the anonymous session when clearAnonymousSessionOnLogin is false', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore, clearAnonymousSessionOnLogin: false });

    await serverClient.passkey.getToken({
      authSession: 'auth_session_challenge_123',
      credential: fakePasskeyCredential,
    });

    expect((await serverClient.anonymous.getSession())?.sub).toBe('anon@2f1c1b7e');
  });

  test('passkey.getToken - a failing anonymous store does not fail the login', async () => {
    const anonymousStore = brokenAnonymousStore();
    const serverClient = newServerClient({ anonymousStore });

    await expect(
      serverClient.passkey.getToken({ authSession: 'auth_session_challenge_123', credential: fakePasskeyCredential })
    ).resolves.toBeDefined();
    expect(await serverClient.getUser()).toBeDefined();
  });

  test('passkey.getToken - does not clear the anonymous session when the exchange fails', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, () =>
        HttpResponse.json({ error: '<error_code>', error_description: '<error_description>' }, { status: 400 })
      )
    );
    const serverClient = newServerClient({ anonymousStore });

    await expect(
      serverClient.passkey.getToken({ authSession: 'auth_session_challenge_123', credential: fakePasskeyCredential })
    ).rejects.toThrow();

    // No user session was established, so the visitor is still anonymous.
    expect((await anonymousStore.get(anonymousSessionIdentifier))?.sessionToken).toBe('<anon_session_token>');
  });

  test('logout - clears the anonymous session along with the user session', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore, transactionStore: transactionStoreWithCode() });

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`), undefined);
    await seedAnonymousSession(anonymousStore);

    await serverClient.logout({ returnTo: '/test_redirect_uri' });

    expect(await serverClient.getUser()).toBeUndefined();
    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('logout - clears the anonymous session when there is no user session', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore });

    const url = await serverClient.logout({ returnTo: '/test_redirect_uri' });

    expect(url.host).toBe(domain);
    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('logout - clears the anonymous session even when clearAnonymousSessionOnLogin is false', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore, clearAnonymousSessionOnLogin: false });

    await serverClient.logout({ returnTo: '/test_redirect_uri' });

    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('logout - a failing anonymous store does not block the logout redirect', async () => {
    const anonymousStore = brokenAnonymousStore();
    const serverClient = newServerClient({ anonymousStore });

    const url = await serverClient.logout({ returnTo: '/test_redirect_uri' });

    expect(url.pathname).toBe('/logout');
    expect(anonymousStore.delete).toHaveBeenCalled();
  });

  test('logout - clears the anonymous session when domains match in resolver mode', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const stateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    stateStore.get.mockResolvedValue({
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: undefined,
      tokenSets: [],
      domain,
      internal: { sid: '<sid>', createdAt: Date.now() },
    } satisfies StateData);
    const serverClient = newServerClient({ anonymousStore, stateStore, domain: async () => domain });

    await serverClient.logout({ returnTo: '/test_redirect_uri' });

    expect(stateStore.delete).toHaveBeenCalled();
    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('logout - keeps everything when the stored session belongs to another domain (resolver mode)', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    server.use(
      http.get('https://other.local/.well-known/openid-configuration', () =>
        HttpResponse.json({
          issuer: 'https://other.local/',
          authorization_endpoint: 'https://other.local/authorize',
          token_endpoint: 'https://other.local/custom/token',
          end_session_endpoint: 'https://other.local/logout',
        })
      )
    );
    const stateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    stateStore.get.mockResolvedValue({
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: undefined,
      tokenSets: [],
      domain,
      internal: { sid: '<sid>', createdAt: Date.now() },
    } satisfies StateData);
    const serverClient = newServerClient({ anonymousStore, stateStore, domain: async () => 'other.local' });

    await serverClient.logout({ returnTo: '/test_redirect_uri' });

    // The state store is left alone for another tenant's session; the anonymous store follows it.
    expect(stateStore.delete).not.toHaveBeenCalled();
    expect((await anonymousStore.get(anonymousSessionIdentifier))?.sessionToken).toBe('<anon_session_token>');
  });

  test('login and logout work unchanged when no anonymousStore is configured', async () => {
    const serverClient = newServerClient({ transactionStore: transactionStoreWithCode() });

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));
    expect(await serverClient.getUser()).toBeDefined();

    await serverClient.logout({ returnTo: '/test_redirect_uri' });
    expect(await serverClient.getUser()).toBeUndefined();
  });

  // ─── startInteractiveLogin: transfer ticket ───────────────────────────────

  test('startInteractiveLogin - appends anon_transfer_token to authorize URL when anonymous session is active', async () => {
    server.use(
      http.post(`https://${domain}/anonymous/token`, () =>
        HttpResponse.json({ anon_transfer_token: 'test-ticket-jwe', token_type: 'N_A', expires_in: 30 })
      )
    );

    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore });

    const url = await serverClient.startInteractiveLogin({
      authorizationParams: { redirect_uri: `https://${domain}/callback` },
    });

    expect(url.searchParams.get('anon_transfer_token')).toBe('test-ticket-jwe');
  });

  test('startInteractiveLogin - no anon_transfer_token when anonymous store is empty', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    // store is empty — no session seeded
    const serverClient = newServerClient({ anonymousStore });

    const url = await serverClient.startInteractiveLogin({
      authorizationParams: { redirect_uri: `https://${domain}/callback` },
    });

    expect(url.searchParams.has('anon_transfer_token')).toBe(false);
  });

  test('startInteractiveLogin - no anon_transfer_token when no anonymousStore configured', async () => {
    const serverClient = newServerClient();

    const url = await serverClient.startInteractiveLogin({
      authorizationParams: { redirect_uri: `https://${domain}/callback` },
    });

    expect(url.searchParams.has('anon_transfer_token')).toBe(false);
  });

  test('startInteractiveLogin - login proceeds without anon_transfer_token when mintTransferToken fails (fail-open)', async () => {
    server.use(
      http.post(`https://${domain}/anonymous/token`, () =>
        HttpResponse.json({ error: 'server_error', error_description: 'oops' }, { status: 500 })
      )
    );

    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore });

    const url = await serverClient.startInteractiveLogin({
      authorizationParams: { redirect_uri: `https://${domain}/callback` },
    });

    // login URL is still returned; transfer ticket failure is silent
    expect(url).toBeDefined();
    expect(url.searchParams.has('anon_transfer_token')).toBe(false);
  });

  test('startInteractiveLogin - sends session_token and correct audience to /anonymous/token', async () => {
    let capturedBody: Record<string, unknown> = {};
    server.use(
      http.post(`https://${domain}/anonymous/token`, async ({ request }) => {
        capturedBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({ anon_transfer_token: 'test-ticket-jwe', token_type: 'N_A', expires_in: 30 });
      })
    );

    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const serverClient = newServerClient({ anonymousStore });

    await serverClient.startInteractiveLogin({
      authorizationParams: { redirect_uri: `https://${domain}/callback` },
    });

    expect(capturedBody.session_token).toBe('<anon_session_token>');
    expect(capturedBody.audience).toBe('urn:auth0:anon_transfer');
  });
});
describe('getAccessToken - refresh and tokenRefreshBuffer', () => {
  const now = () => Math.floor(Date.now() / 1000);

  const audience = 'https://api.example.com';

  const refreshResponse = (
    options: { scope?: string; tokenType?: string; idToken?: boolean; refreshToken?: string } = {}
  ) => {
    const response = new TokenResponse(
      '<access_token_refreshed>',
      now() + 3600,
      options.idToken === false ? undefined : '<id_token_refreshed>',
      options.refreshToken,
      options.scope ?? 'read:data',
      options.idToken === false
        ? undefined
        : asIdTokenClaims({ iss: `https://${domain}/`, sub: 'user_123', iat: now(), exp: now() + 3600, name: 'New' })
    );
    response.tokenType = options.tokenType ?? 'bearer';
    return response;
  };

  const session = (tokenSets: StateData['tokenSets'] = []): StateData => ({
    user: { sub: 'user_123', iss: `https://${domain}/`, name: 'Old' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets,
    domain,
    internal: { sid: '<sid>', createdAt: now() },
  });

  const cachedTokenSet = (expiresIn: number, overrides: Partial<StateData['tokenSets'][number]> = {}) => ({
    audience,
    accessToken: '<access_token_cached>',
    scope: 'read:data',
    expiresAt: now() + expiresIn,
    ...overrides,
  });

  /** A state store whose `get` returns whatever was last `set`, so consecutive calls see the update. */

  const setup = (options: { stored?: StateData; tokenRefreshBuffer?: number } = {}) => {
    let current = options.stored;
    const stateStore = {
      get: vi.fn(async () => current),
      set: vi.fn(async (_identifier: string, stateData: StateData) => {
        current = stateData;
      }),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
      ...(options.tokenRefreshBuffer !== undefined && { tokenRefreshBuffer: options.tokenRefreshBuffer }),
    });
    return { serverClient, stateStore, saved: () => current };
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('refresh option', () => {
    test('refresh: true skips a valid cached token, then returns and saves the new one', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
      const { serverClient, stateStore, saved } = setup({ stored: session([cachedTokenSet(3600)]) });

      const tokenSet = await serverClient.getAccessToken({ audience, scope: 'read:data', refresh: true }, {});

      expect(spy).toHaveBeenCalledOnce();
      expect(tokenSet.accessToken).toBe('<access_token_refreshed>');
      expect(stateStore.set).toHaveBeenCalledOnce();
      expect(saved()!.tokenSets).toHaveLength(1);
      expect(saved()!.tokenSets[0]!.accessToken).toBe('<access_token_refreshed>');
    });

    test.each([{ refresh: false }, {}])('%o serves the cached token without a token call', async (options) => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');
      const { serverClient, stateStore } = setup({ stored: session([cachedTokenSet(3600)]) });

      const tokenSet = await serverClient.getAccessToken({ audience, scope: 'read:data', ...options }, {});

      expect(spy).not.toHaveBeenCalled();
      expect(tokenSet.accessToken).toBe('<access_token_cached>');
      expect(stateStore.set).not.toHaveBeenCalled();
    });

    test('the one-argument form { refresh: true } is read as token options, not store options', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
      const stored = session([cachedTokenSet(3600, { audience: 'default', scope: undefined })]);
      const { serverClient, stateStore } = setup({ stored });

      const tokenSet = await serverClient.getAccessToken({ refresh: true });

      expect(spy).toHaveBeenCalledOnce();
      expect(tokenSet.accessToken).toBe('<access_token_refreshed>');
      // Not passed down as store options.
      expect(stateStore.get).toHaveBeenCalledWith('__a0_session', undefined);
    });
  });

  describe('tokenRefreshBuffer', () => {
    test('default 0: a token with seconds left is served from the cache', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');
      const { serverClient } = setup({ stored: session([cachedTokenSet(5)]) });

      const tokenSet = await serverClient.getAccessToken({ audience, scope: 'read:data' }, {});

      expect(spy).not.toHaveBeenCalled();
      expect(tokenSet.accessToken).toBe('<access_token_cached>');
    });

    test('buffer 60: a token expiring in 30s is refreshed', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
      const { serverClient } = setup({ stored: session([cachedTokenSet(30)]), tokenRefreshBuffer: 60 });

      const tokenSet = await serverClient.getAccessToken({ audience, scope: 'read:data' }, {});

      expect(spy).toHaveBeenCalledOnce();
      expect(tokenSet.accessToken).toBe('<access_token_refreshed>');
    });

    test('buffer 60: a token expiring in 120s is served from the cache', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');
      const { serverClient } = setup({ stored: session([cachedTokenSet(120)]), tokenRefreshBuffer: 60 });

      const tokenSet = await serverClient.getAccessToken({ audience, scope: 'read:data' }, {});

      expect(spy).not.toHaveBeenCalled();
      expect(tokenSet.accessToken).toBe('<access_token_cached>');
    });

    test.each([-1, NaN, Infinity, -Infinity, '60' as unknown as number])(
      'the constructor rejects %s',
      (tokenRefreshBuffer) => {
        expect(() => setup({ tokenRefreshBuffer })).toThrowError(
          new InvalidConfigurationError('tokenRefreshBuffer must be a finite number >= 0')
        );
      }
    );

    test('the constructor rejects an explicit null, and accepts an explicit 0', () => {
      expect(() => setup({ tokenRefreshBuffer: null as unknown as number })).toThrowError(
        new InvalidConfigurationError('tokenRefreshBuffer must be a finite number >= 0')
      );
      expect(() => setup({ tokenRefreshBuffer: 0 })).not.toThrow();
    });

    test('buffer 60 without a refresh token: a token expiring in 30s is still served, not thrown', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');
      const { serverClient } = setup({
        stored: { ...session([cachedTokenSet(30)]), refreshToken: undefined },
        tokenRefreshBuffer: 60,
      });

      const tokenSet = await serverClient.getAccessToken({ audience, scope: 'read:data' }, {});

      expect(spy).not.toHaveBeenCalled();
      expect(tokenSet.accessToken).toBe('<access_token_cached>');
    });

    test("buffer 60, no audience, the refresh token known to be another audience's: a valid token is served", async () => {
      // The latest login returned no refresh token, so the session keeps an earlier login's, for another API. A refresh
      // without an audience is refused, so the buffer does not apply and a token that is still valid is served.
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');
      const stored = session([cachedTokenSet(30)]);
      stored.internal = {
        ...stored.internal,
        refreshTokenAudience: 'https://other.example.com',
        refreshTokenFingerprint: fingerprintRefreshToken('<refresh_token>'),
      };
      const { serverClient } = setup({ stored, tokenRefreshBuffer: 60 });

      const tokenSet = await serverClient.getAccessToken({ scope: 'read:data' }, {});

      expect(spy).not.toHaveBeenCalled();
      expect(tokenSet.accessToken).toBe('<access_token_cached>');
    });

    test("buffer 60, no audience, the refresh token known to be another audience's: an expired token still throws", async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');
      const stored = session([cachedTokenSet(-10)]);
      stored.internal = {
        ...stored.internal,
        refreshTokenAudience: 'https://other.example.com',
        refreshTokenFingerprint: fingerprintRefreshToken('<refresh_token>'),
      };
      const { serverClient } = setup({ stored, tokenRefreshBuffer: 60 });

      await expect(serverClient.getAccessToken({ scope: 'read:data' }, {})).rejects.toThrowError(/belongs to another audience/);
      expect(spy).not.toHaveBeenCalled();
    });

    test('buffer 60 without a refresh token: an expired token still throws', async () => {
      const { serverClient } = setup({
        stored: { ...session([cachedTokenSet(-10)]), refreshToken: undefined },
        tokenRefreshBuffer: 60,
      });

      await expect(serverClient.getAccessToken({ audience, scope: 'read:data' }, {})).rejects.toThrowError(
        TokenByRefreshTokenError
      );
    });

    test('applies to cached connection tokens', async () => {
      const spy = vi
        .spyOn(AuthClient.prototype, 'getTokenForConnection')
        .mockResolvedValue(refreshResponse({ idToken: false }));
      const stored: StateData = {
        ...session(),
        connectionTokenSets: [
          { connection: 'google-oauth2', accessToken: '<connection_cached>', scope: undefined, expiresAt: now() + 30 },
        ],
      };

      const withoutBuffer = setup({ stored });
      expect(
        (await withoutBuffer.serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).accessToken
      ).toBe('<connection_cached>');
      expect(spy).not.toHaveBeenCalled();

      const withBuffer = setup({ stored, tokenRefreshBuffer: 60 });
      expect(
        (await withBuffer.serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).accessToken
      ).toBe('<access_token_refreshed>');
      expect(spy).toHaveBeenCalledOnce();
    });
  });
});

describe('getAccessTokenForConnection - subject token and cleanup', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token' as const;

  const exchanged = () => new TokenResponse('<connection_token_new>', now() + 3600, undefined, undefined, '<scope>');

  const entry = (accessToken: string, expiresIn: number, loginHint?: string) => ({
    connection: 'google-oauth2',
    ...(loginHint && { loginHint }),
    accessToken,
    scope: '<scope>',
    expiresAt: now() + expiresIn,
  });

  const session = (overrides: Partial<StateData> = {}): StateData => ({
    user: { sub: 'user_123' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: now() },
    ...overrides,
  });

  /** A state store whose `get` returns whatever was last `set`. */
  const setup = (
    options: {
      stored?: StateData;
      tokenRefreshBuffer?: number;
      audience?: string;
      failingSet?: boolean;
    } = {}
  ) => {
    let current = options.stored;
    const stateStore = {
      get: vi.fn(async () => current),
      set: vi.fn(async (_identifier: string, stateData: StateData) => {
        if (options.failingSet) {
          throw new Error('store down');
        }
        current = stateData;
      }),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
      ...(options.audience && { authorizationParams: { audience: options.audience } }),
      ...(options.tokenRefreshBuffer !== undefined && { tokenRefreshBuffer: options.tokenRefreshBuffer }),
    });
    return { serverClient, stateStore, saved: () => current };
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('no token to exchange', () => {
    test('without a refresh token, a cached token inside the buffer is still returned', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenForConnection');
      const { serverClient } = setup({
        stored: session({ refreshToken: undefined, connectionTokenSets: [entry('<cached>', 30)] }),
        tokenRefreshBuffer: 60,
      });

      const result = await serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' });

      expect(result.accessToken).toBe('<cached>');
      expect(spy).not.toHaveBeenCalled();
    });

    test('without a refresh token, an expired cached token throws', async () => {
      const { serverClient } = setup({
        stored: session({ refreshToken: undefined, connectionTokenSets: [entry('<cached>', -10)] }),
      });

      await expect(serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).rejects.toThrowError(
        new TokenForConnectionError(
          'A refresh token was not found but is required to be able to retrieve an access token for a connection.'
        )
      );
    });
  });

  describe('subjectTokenType', () => {
    test('the access token type sends the access token for the configured audience, without a refresh token', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockResolvedValue(exchanged());
      const { serverClient } = setup({
        audience: 'https://api.example.com',
        stored: session({
          refreshToken: undefined,
          tokenSets: [
            { audience: 'https://other.example.com', accessToken: '<other_at>', expiresAt: now() + 3600, scope: 'a' },
            { audience: 'https://api.example.com', accessToken: '<api_at>', expiresAt: now() + 3600, scope: 'b' },
          ],
        }),
      });

      const result = await serverClient.getAccessTokenForConnection({
        connection: 'google-oauth2',
        subjectTokenType: ACCESS_TOKEN_TYPE,
      });

      expect(result.accessToken).toBe('<connection_token_new>');
      expect(spy).toHaveBeenCalledWith(
        { connection: 'google-oauth2', loginHint: undefined, accessToken: '<api_at>' },
        undefined
      );
    });

    test('without a configured audience, the access token type uses the default audience entry', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockResolvedValue(exchanged());
      const { serverClient } = setup({
        stored: session({
          tokenSets: [{ audience: 'default', accessToken: '<login_at>', expiresAt: now() + 3600, scope: 'openid' }],
        }),
      });

      await serverClient.getAccessTokenForConnection({ connection: 'google-oauth2', subjectTokenType: ACCESS_TOKEN_TYPE });

      expect(spy.mock.calls[0]![0]).toEqual({ connection: 'google-oauth2', loginHint: undefined, accessToken: '<login_at>' });
    });

    test('the access token type throws when the session has no access token for the audience', async () => {
      const { serverClient } = setup({ stored: session() });

      await expect(
        serverClient.getAccessTokenForConnection({ connection: 'google-oauth2', subjectTokenType: ACCESS_TOKEN_TYPE })
      ).rejects.toThrowError(
        new TokenForConnectionError(
          'An access token was not found but is required to be able to retrieve an access token for a connection.'
        )
      );
    });

    test('the access token type skips an expired session token and exchanges a valid one of the audience', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockResolvedValue(exchanged());
      const { serverClient } = setup({
        audience: 'https://api.example.com',
        stored: session({
          tokenSets: [
            { audience: 'https://api.example.com', accessToken: '<expired_at>', expiresAt: now() - 10, scope: 'a' },
            { audience: 'https://api.example.com', accessToken: '<valid_at>', expiresAt: now() + 3600, scope: 'b' },
          ],
        }),
      });

      await serverClient.getAccessTokenForConnection({ connection: 'google-oauth2', subjectTokenType: ACCESS_TOKEN_TYPE });

      expect(spy.mock.calls[0]![0]).toEqual({ connection: 'google-oauth2', loginHint: undefined, accessToken: '<valid_at>' });
    });

    test('the access token type with only an expired session token serves a cached connection token inside the buffer', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenForConnection');
      const { serverClient } = setup({
        audience: 'https://api.example.com',
        tokenRefreshBuffer: 60,
        stored: session({
          tokenSets: [{ audience: 'https://api.example.com', accessToken: '<expired_at>', expiresAt: now() - 10, scope: 'a' }],
          connectionTokenSets: [entry('<cached>', 30)],
        }),
      });

      const result = await serverClient.getAccessTokenForConnection({
        connection: 'google-oauth2',
        subjectTokenType: ACCESS_TOKEN_TYPE,
      });

      expect(result.accessToken).toBe('<cached>');
      expect(spy).not.toHaveBeenCalled();
    });

    test('the default sends the refresh token', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockResolvedValue(exchanged());
      const { serverClient } = setup({ stored: session() });

      await serverClient.getAccessTokenForConnection({ connection: 'google-oauth2', loginHint: 'a@example.com' });

      expect(spy.mock.calls[0]![0]).toEqual({
        connection: 'google-oauth2',
        loginHint: 'a@example.com',
        refreshToken: '<refresh_token>',
      });
    });
  });

  describe('failed exchange', () => {
    const failure = () => new TokenForConnectionError("Failed to exchange token for connection 'google-oauth2'.");

    test('removes the expired cached entry, keeps the others, and throws the exchange error', async () => {
      const error = failure();
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockRejectedValue(error);
      const { serverClient, stateStore, saved } = setup({
        stored: session({
          connectionTokenSets: [{ ...entry('<other>', 3600), connection: 'github' }, entry('<dead>', -10)],
        }),
      });

      await expect(serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).rejects.toBe(error);

      expect(stateStore.set).toHaveBeenCalledOnce();
      expect(saved()!.connectionTokenSets!.map((t) => t.accessToken)).toEqual(['<other>']);
    });

    test('removes the list when its last entry is removed', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockRejectedValue(failure());
      const { serverClient, saved } = setup({ stored: session({ connectionTokenSets: [entry('<dead>', -10)] }) });

      await expect(serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).rejects.toThrow();

      expect(saved()).not.toHaveProperty('connectionTokenSets');
    });

    test('keeps a cached entry that has not expired yet (inside the buffer)', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockRejectedValue(failure());
      const { serverClient, stateStore } = setup({
        stored: session({ connectionTokenSets: [entry('<still_valid>', 30)] }),
        tokenRefreshBuffer: 60,
      });

      await expect(serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).rejects.toThrow();

      expect(stateStore.set).not.toHaveBeenCalled();
    });

    test('writes nothing when there was no cached entry', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockRejectedValue(failure());
      const { serverClient, stateStore } = setup({ stored: session() });

      await expect(serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).rejects.toThrow();

      expect(stateStore.set).not.toHaveBeenCalled();
    });

    test('writes nothing for an error that is not an exchange error', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockRejectedValue(new Error('discovery failed'));
      const { serverClient, stateStore } = setup({ stored: session({ connectionTokenSets: [entry('<dead>', -10)] }) });

      await expect(serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).rejects.toThrowError(
        'discovery failed'
      );

      expect(stateStore.set).not.toHaveBeenCalled();
    });

    test('throws the exchange error when removing the entry fails', async () => {
      const error = failure();
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockRejectedValue(error);
      const { serverClient } = setup({
        stored: session({ connectionTokenSets: [entry('<dead>', -10)] }),
        failingSet: true,
      });

      await expect(serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).rejects.toBe(error);
    });

    test('throws the exchange error when the store throws synchronously', async () => {
      const error = failure();
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockRejectedValue(error);
      const { serverClient, stateStore } = setup({ stored: session({ connectionTokenSets: [entry('<dead>', -10)] }) });
      stateStore.set.mockImplementation((() => {
        throw new Error('sync store error');
      }) as never);

      await expect(serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).rejects.toBe(error);
    });

    test('removes a cached entry that expired while the exchange ran', async () => {
      // Five seconds left at the start, so it is not expired then; the exchange fails ten seconds later.
      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockImplementation(async () => {
          vi.setSystemTime(Date.now() + 10_000);
          throw failure();
        });
        const { serverClient, saved } = setup({
          stored: session({ connectionTokenSets: [entry('<about_to_expire>', 5)] }),
          tokenRefreshBuffer: 60,
        });

        await expect(serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' })).rejects.toThrow();

        expect(saved()).not.toHaveProperty('connectionTokenSets');
      } finally {
        vi.useRealTimers();
      }
    });
  });

  describe('the session changes while the exchange runs', () => {
    const failure = () => new TokenForConnectionError("Failed to exchange token for connection 'google-oauth2'.");

    /** Runs the exchange, and lets `during` write the session (another request) while it runs. */
    const runWith = async (result: 'success' | 'failure', during: (set: (s: StateData | undefined) => void) => void) => {
      const { serverClient, saved, stateStore } = setup({ stored: session({ connectionTokenSets: [entry('<dead>', -10)] }) });
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockImplementation(async () => {
        during((next) => stateStore.set('__a0_session', next as StateData));
        if (result === 'failure') {
          throw failure();
        }
        return exchanged();
      });
      const call = serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' });
      return { call, saved, stateStore };
    };

    test.each(['success', 'failure'] as const)('%s: a logout during the exchange is not undone', async (result) => {
      const { call, saved } = await runWith(result, (set) => set(undefined));

      if (result === 'success') {
        await expect(call).resolves.toMatchObject({ accessToken: '<connection_token_new>' });
      } else {
        await expect(call).rejects.toThrow();
      }
      expect(saved()).toBeUndefined();
    });

    test.each(['success', 'failure'] as const)(
      '%s: a refresh token rotated during the exchange is kept',
      async (result) => {
        const { call, saved } = await runWith(result, (set) =>
          set(session({ refreshToken: '<rotated_refresh_token>', connectionTokenSets: [entry('<dead>', -10)] }))
        );

        if (result === 'success') {
          await expect(call).resolves.toMatchObject({ accessToken: '<connection_token_new>' });
        } else {
          await expect(call).rejects.toThrowError("Failed to exchange token for connection 'google-oauth2'.");
        }

        expect(saved()!.refreshToken).toBe('<rotated_refresh_token>');
        expect(saved()!.connectionTokenSets?.map((t) => t.accessToken) ?? []).toEqual(
          result === 'success' ? ['<connection_token_new>'] : []
        );
      }
    );

    test('failure: a connection token renewed by another call during the exchange is not removed', async () => {
      const { call, saved } = await runWith('failure', (set) =>
        set(session({ connectionTokenSets: [entry('<renewed_elsewhere>', 3600)] }))
      );

      await expect(call).rejects.toThrow();

      expect(saved()!.connectionTokenSets!.map((t) => t.accessToken)).toEqual(['<renewed_elsewhere>']);
    });
  });
});



describe('passkey.getToken - a login starts a fresh session', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const probe = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

  const passkeyTokenResponse = (claims: Record<string, unknown>) =>
    new TokenResponse(
      '<access_token_new>',
      now() + 500,
      '<id_token_new>',
      '<refresh_token_new>',
      '<scope>',
      asIdTokenClaims({ iss: `https://${domain}/`, sub: 'user_123', iat: now(), exp: now() + 500, ...claims })
    );

  const existingSession = (user: Record<string, unknown>): StateData => ({
    user: { iss: `https://${domain}/`, sub: 'user_123', ...user },
    idToken: '<id_token_old>',
    refreshToken: '<refresh_token_old>',
    tokenSets: [
      { audience: 'https://other-api', scope: 'openid', accessToken: '<other_access_token>', expiresAt: now() + 500 },
    ],
    domain,
    internal: { sid: '<sid_old>', createdAt: 1000 },
  });

  const run = async (session: StateData, claims: Record<string, unknown>) => {
    vi.spyOn(Object.getPrototypeOf(probe.passkey), 'getTokenByPasskey').mockResolvedValue(passkeyTokenResponse(claims));
    const stateStore = {
      get: vi.fn().mockResolvedValue(session),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });

    await serverClient.passkey.getToken({ authSession: '<auth_session>', credential: {} as never });

    return stateStore.set.mock.calls[0]![1] as StateData;
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('a re-login of the same user takes user, sid and the start time from the new login, and keeps other token sets', async () => {
    const before = now();
    const saved = await run(existingSession({ name: 'Old Name' }), { sid: '<sid_new>', name: 'New Name' });

    expect(saved.user).toEqual(expect.objectContaining({ sub: 'user_123', sid: '<sid_new>', name: 'New Name' }));
    expect(saved.internal.sid).toBe('<sid_new>');
    expect(saved.internal.createdAt).toBeGreaterThanOrEqual(before);
    expect(saved.tokenSets.map((tokenSet) => tokenSet.audience)).toEqual(['default', 'https://other-api']);
  });

  test('a login into another organization replaces the existing session', async () => {
    const saved = await run(existingSession({ org_id: 'org_old' }), { sid: '<sid_new>', org_id: 'org_new' });

    expect(saved.user).toEqual(expect.objectContaining({ org_id: 'org_new' }));
    expect(saved.refreshToken).toBe('<refresh_token_new>');
    expect(saved.tokenSets.map((tokenSet) => tokenSet.audience)).toEqual(['default']);
  });
});

describe('login methods - a login starts a fresh session', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const issuer = `https://${domain}/`;

  const loginResponse = (claims: Record<string, unknown> = {}) =>
    new TokenResponse(
      '<access_token_new>',
      now() + 500,
      '<id_token_new>',
      '<refresh_token_new>',
      '<scope>',
      asIdTokenClaims({ iss: issuer, sub: 'user_123', sid: '<sid_new>', name: 'New Name', iat: now(), exp: now() + 500, ...claims })
    );

  const existingSession = (): StateData => ({
    user: { iss: issuer, sub: 'user_123', sid: '<sid_old>', name: 'Old Name', org_id: 'org_old' },
    idToken: '<id_token_old>',
    refreshToken: '<refresh_token_old>',
    tokenSets: [
      { audience: 'https://other-api', scope: 'openid', accessToken: '<other_access_token>', expiresAt: now() + 500 },
    ],
    domain,
    internal: { sid: '<sid_old>', createdAt: 1000 },
  });

  // Every login method, with the method of the AuthClient that it gets its tokens from.
  const loginMethods: {
    name: string;
    authClientMethod: string;
    login: (serverClient: ServerClient) => Promise<unknown>;
    transaction?: Record<string, unknown>;
  }[] = [
    {
      name: 'loginBackchannel',
      authClientMethod: 'backchannelAuthentication',
      login: (c) => c.loginBackchannel({ loginHint: { sub: 'user_123' }, bindingMessage: '<binding_message>' }),
    },
    {
      name: 'completePasswordless (email)',
      authClientMethod: 'getTokenByPasswordlessEmail',
      login: (c) => c.completePasswordless({ connection: 'email', email: 'user@example.com', verificationCode: '123456' }),
    },
    {
      name: 'completePasswordless (sms)',
      authClientMethod: 'getTokenByPasswordlessSms',
      login: (c) => c.completePasswordless({ connection: 'sms', phoneNumber: '+14155550100', verificationCode: '123456' }),
    },
    {
      name: 'completePasswordlessMagicLink',
      authClientMethod: 'getTokenByMagicLinkCode',
      login: (c) => c.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=s1`)),
      transaction: { state: 's1', domain },
    },
    {
      name: 'loginWithCustomTokenExchange',
      authClientMethod: 'exchangeToken',
      login: (c) => c.loginWithCustomTokenExchange({ subjectToken: 'external-token', subjectTokenType: 'urn:acme:legacy-token' }),
    },
  ];

  const run = async (
    { authClientMethod, login, transaction }: (typeof loginMethods)[number],
    claims: Record<string, unknown>
  ) => {
    vi.spyOn(AuthClient.prototype as unknown as Record<string, (...args: unknown[]) => unknown>, authClientMethod).mockResolvedValue(
      loginResponse(claims)
    );
    const stateStore = {
      get: vi.fn().mockResolvedValue(existingSession()),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn().mockResolvedValue(transaction), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });

    await login(serverClient);

    return stateStore.set.mock.calls[0]![1] as StateData;
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test.each(loginMethods)(
    '$name: a re-login of the same user takes user, sid and the start time from the new login, and keeps other token sets',
    async (method) => {
      const before = now();
      const saved = await run(method, { org_id: 'org_old' });

      expect(saved.user).toEqual(expect.objectContaining({ sub: 'user_123', sid: '<sid_new>', name: 'New Name' }));
      expect(saved.internal.sid).toBe('<sid_new>');
      expect(saved.internal.createdAt).toBeGreaterThanOrEqual(before);
      expect(saved.tokenSets.map((tokenSet) => tokenSet.audience)).toContain('https://other-api');
    }
  );

  test.each(loginMethods)('$name: a login into another organization replaces the existing session', async (method) => {
    const saved = await run(method, { org_id: 'org_new' });

    expect(saved.user).toEqual(expect.objectContaining({ org_id: 'org_new', sid: '<sid_new>' }));
    expect(saved.refreshToken).toBe('<refresh_token_new>');
    expect(saved.tokenSets.map((tokenSet) => tokenSet.audience)).not.toContain('https://other-api');
  });
});

describe('allowInsecureRequests and keepDomainPath', () => {
  const secret = '<secret>';

  /** Mocks an authorization server; returns the URLs it was called on. */
  const useAuthorizationServer = (origin: string, issuer: string, discoveryUrl: string) => {
    const calls: string[] = [];
    server.use(
      http.get(discoveryUrl, ({ request }) => {
        calls.push(`GET ${request.url}`);
        return HttpResponse.json({
          issuer,
          authorization_endpoint: `${origin}/authorize`,
          token_endpoint: `${origin}/oauth/token`,
          jwks_uri: `${origin}/.well-known/jwks.json`,
        });
      }),
      http.post(`${origin}/oauth/token`, ({ request }) => {
        calls.push(`POST ${request.url}`);
        return HttpResponse.json({ access_token: '<access_token_new>', token_type: 'Bearer', expires_in: 3600 });
      })
    );
    return calls;
  };

  const session = (sessionDomain: string): StateData => ({
    user: { sub: 'user_123' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    domain: sessionDomain,
    internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
  });

  const stateStoreWith = (stored?: StateData) => ({
    get: vi.fn().mockResolvedValue(stored),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  });

  const newClient = (options: Partial<ConstructorParameters<typeof ServerClient>[0]>) =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore: new DefaultStateStore({ secret }),
      transactionStore: new DefaultTransactionStore({ secret }),
      authorizationParams: { redirect_uri: 'http://localhost:4000/callback' },
      ...options,
    });

  test('an http domain with allowInsecureRequests uses http for discovery, the token endpoint and logout', async () => {
    const origin = 'http://localhost:3999';
    const calls = useAuthorizationServer(origin, `${origin}/`, `${origin}/.well-known/openid-configuration`);
    const serverClient = newClient({
      domain: origin,
      allowInsecureRequests: true,
      stateStore: stateStoreWith(session('localhost:3999')),
    });

    const loginUrl = await serverClient.startInteractiveLogin();
    const tokenSet = await serverClient.getAccessToken();
    const logoutUrl = await serverClient.logout({ returnTo: 'http://localhost:4000' });

    expect(loginUrl.origin).toBe(origin);
    expect(tokenSet.accessToken).toBe('<access_token_new>');
    expect(logoutUrl.origin + logoutUrl.pathname).toBe(`${origin}/v2/logout`);
    expect(calls).toEqual([`GET ${origin}/.well-known/openid-configuration`, `POST ${origin}/oauth/token`]);
  });

  test('an http domain without allowInsecureRequests still uses https, as before', async () => {
    const calls = useAuthorizationServer(
      'https://localhost:3999',
      'https://localhost:3999/',
      'https://localhost:3999/.well-known/openid-configuration'
    );

    const loginUrl = await newClient({ domain: 'http://localhost:3999' }).startInteractiveLogin();

    expect(loginUrl.origin).toBe('https://localhost:3999');
    expect(calls).toEqual(['GET https://localhost:3999/.well-known/openid-configuration']);
  });

  /** Mocks discovery over https that lists `http` endpoints; returns the URLs it was called on. */
  const useMixedServer = (host: string) => {
    const calls: string[] = [];
    server.use(
      http.get(`https://${host}/.well-known/openid-configuration`, ({ request }) => {
        calls.push(`GET ${request.url}`);
        return HttpResponse.json({
          issuer: `https://${host}/`,
          authorization_endpoint: `http://${host}/authorize`,
          token_endpoint: `http://${host}/oauth/token`,
          jwks_uri: `https://${host}/.well-known/jwks.json`,
        });
      }),
      http.post(`http://${host}/oauth/token`, ({ request }) => {
        calls.push(`POST ${request.url}`);
        return HttpResponse.json({ access_token: '<access_token_new>', token_type: 'Bearer', expires_in: 3600 });
      })
    );
    return calls;
  };

  /** The URL of the first request a login makes (the discovery request), answered with a 404. */
  const firstRequestOfLogin = async (options: Partial<ConstructorParameters<typeof ServerClient>[0]>) => {
    const urls: string[] = [];
    server.use(
      http.get(/.*/, ({ request }) => {
        urls.push(request.url);
        return new HttpResponse(null, { status: 404 });
      })
    );
    await newClient({ discoveryCache: { ttl: 0 }, ...options })
      .startInteractiveLogin()
      .catch(() => undefined);
    return urls[0];
  };

  test('a domain resolver never allows http endpoints from the discovery document, even with allowInsecureRequests', async () => {
    const calls = useMixedServer('mixed-resolver.test');
    const serverClient = newClient({
      domain: () => 'mixed-resolver.test',
      allowInsecureRequests: true,
      stateStore: stateStoreWith(session('mixed-resolver.test')),
    });

    await expect(serverClient.getAccessToken()).rejects.toBeInstanceOf(Auth0AuthJs.TokenByRefreshTokenError);
    expect(calls).toEqual(['GET https://mixed-resolver.test/.well-known/openid-configuration']);
  });

  test('a domain resolver uses https even for an http URL, with allowInsecureRequests', async () => {
    const calls = useAuthorizationServer(
      'https://localhost:3998',
      'https://localhost:3998/',
      'https://localhost:3998/.well-known/openid-configuration'
    );

    const loginUrl = await newClient({
      domain: () => 'http://localhost:3998',
      allowInsecureRequests: true,
    }).startInteractiveLogin();

    expect(loginUrl.origin).toBe('https://localhost:3998');
    expect(calls).toEqual(['GET https://localhost:3998/.well-known/openid-configuration']);
  });

  test('a static https domain with allowInsecureRequests uses http endpoints from the discovery document', async () => {
    const calls = useMixedServer('mixed-static-on.test');
    const serverClient = newClient({
      domain: 'mixed-static-on.test',
      allowInsecureRequests: true,
      stateStore: stateStoreWith(session('mixed-static-on.test')),
    });

    const loginUrl = await serverClient.startInteractiveLogin();
    const tokenSet = await serverClient.getAccessToken();

    expect(loginUrl.origin).toBe('http://mixed-static-on.test');
    expect(tokenSet.accessToken).toBe('<access_token_new>');
    expect(calls).toEqual([
      'GET https://mixed-static-on.test/.well-known/openid-configuration',
      'POST http://mixed-static-on.test/oauth/token',
    ]);
  });

  test('a static https domain without allowInsecureRequests refuses http endpoints from the discovery document', async () => {
    const calls = useMixedServer('mixed-static-off.test');
    const serverClient = newClient({
      domain: 'mixed-static-off.test',
      stateStore: stateStoreWith(session('mixed-static-off.test')),
    });

    await expect(serverClient.getAccessToken()).rejects.toBeInstanceOf(Auth0AuthJs.TokenByRefreshTokenError);
    expect(calls).toEqual(['GET https://mixed-static-off.test/.well-known/openid-configuration']);
  });

  test('a domain resolver refuses backchannel logout when jwks_uri uses http, without fetching it', async () => {
    const host = 'jwks-http.test';
    const jwksFetches: string[] = [];
    server.use(
      http.get(`https://${host}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `https://${host}/`,
          authorization_endpoint: `https://${host}/authorize`,
          token_endpoint: `https://${host}/oauth/token`,
          jwks_uri: `http://${host}/.well-known/jwks.json`,
        })
      ),
      http.get(`http://${host}/.well-known/jwks.json`, ({ request }) => {
        jwksFetches.push(request.url);
        return HttpResponse.json({ keys: jwks });
      })
    );
    const stateStore = stateStoreWith();
    const logoutToken = await generateToken(host, 'user_123', '<client_id>', undefined, {
      sid: '<sid>',
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    });

    await expect(
      newClient({ domain: () => host, allowInsecureRequests: true, stateStore }).handleBackchannelLogout(logoutToken)
    ).rejects.toBeInstanceOf(Auth0AuthJs.VerifyLogoutTokenError);
    expect(jwksFetches).toEqual([]);
    expect(stateStore.deleteByLogoutToken).not.toHaveBeenCalled();
  });

  test.each([
    ['static', (value: string) => value],
    ['resolver', (value: string) => () => value],
  ] as const)('a %s host that starts with "http" is a host, not a URL', async (_mode, toDomain) => {
    for (const host of ['httpbin.example.com', 'https-login.example.com']) {
      expect(await firstRequestOfLogin({ domain: toDomain(host) })).toBe(
        `https://${host}/.well-known/openid-configuration`
      );
    }
  });

  test('an upper-case scheme is recognised, and the host is lower-cased', async () => {
    expect(await firstRequestOfLogin({ domain: 'HTTPS://Tenant.example.com' })).toBe(
      'https://tenant.example.com/.well-known/openid-configuration'
    );
    expect(await firstRequestOfLogin({ domain: 'HTTP://localhost:3997', allowInsecureRequests: true })).toBe(
      'http://localhost:3997/.well-known/openid-configuration'
    );
  });

  test('a bare host with a port and a path keeps both with keepDomainPath', async () => {
    expect(await firstRequestOfLogin({ domain: 'host.example.com:8443/oauth2/a', keepDomainPath: true })).toBe(
      'https://host.example.com:8443/oauth2/a/.well-known/openid-configuration'
    );
  });

  test('the query, fragment and credentials of a domain URL are dropped, as before', async () => {
    const value = 'https://user:pass@strip.example.com/?x=1#frag';
    const expected = 'https://strip.example.com/.well-known/openid-configuration';

    expect(await firstRequestOfLogin({ domain: value })).toBe(expected);
    expect(await firstRequestOfLogin({ domain: () => value })).toBe(expected);
  });

  test('with keepDomainPath, a static /.well-known/ metadata URL is refused by the constructor', () => {
    const metadataUrl = 'https://myorg.okta.test/oauth2/default/.well-known/openid-configuration';

    expect(() => newClient({ domain: metadataUrl, keepDomainPath: true })).toThrow(Auth0AuthJs.DomainValidationError);
  });

  test('keepDomainPath discovers a path issuer under its path and stores the path in the domain', async () => {
    const issuer = 'https://myorg.okta.test/oauth2/default';
    const calls = useAuthorizationServer('https://myorg.okta.test', issuer, `${issuer}/.well-known/openid-configuration`);
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };

    const loginUrl = await newClient({ domain: issuer, keepDomainPath: true, transactionStore }).startInteractiveLogin();

    expect(loginUrl.origin + loginUrl.pathname).toBe('https://myorg.okta.test/authorize');
    expect(calls).toEqual([`GET ${issuer}/.well-known/openid-configuration`]);
    expect(transactionStore.set.mock.calls[0]![1].domain).toBe('myorg.okta.test/oauth2/default');
  });

  test('with keepDomainPath, a session of another issuer on the same host is not served', async () => {
    const stored = session('myorg.okta.test/oauth2/a');

    const sameIssuer = newClient({
      domain: () => 'https://myorg.okta.test/oauth2/a',
      keepDomainPath: true,
      stateStore: stateStoreWith(stored),
    });
    const otherIssuer = newClient({
      domain: () => 'https://myorg.okta.test/oauth2/b',
      keepDomainPath: true,
      stateStore: stateStoreWith(stored),
    });

    expect(await sameIssuer.getUser()).toEqual({ sub: 'user_123' });
    expect(await otherIssuer.getUser()).toBeUndefined();
  });

  test('with keepDomainPath, a legacy session with only an ID token is matched on the issuer path', async () => {
    const legacy: StateData = {
      user: { sub: 'user_123' },
      // A path issuer's ID token carries the issuer exactly as configured, without a trailing slash.
      idToken: await generateToken('myorg.okta.test', 'user_123', '<client_id>', 'https://myorg.okta.test/oauth2/a'),
      refreshToken: '<refresh_token>',
      tokenSets: [],
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    };
    const clientFor = (issuer: string) =>
      newClient({ domain: () => issuer, keepDomainPath: true, stateStore: stateStoreWith(legacy) });

    expect(await clientFor('https://myorg.okta.test/oauth2/a').getUser()).toEqual({ sub: 'user_123' });
    expect(await clientFor('https://myorg.okta.test/oauth2/b').getUser()).toBeUndefined();
  });

  test('with keepDomainPath, a legacy session with only user.iss is matched on the issuer path', async () => {
    const legacy: StateData = {
      user: { sub: 'user_123', iss: 'https://myorg.okta.test/oauth2/a' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    };
    const clientFor = (issuer: string) =>
      newClient({ domain: () => issuer, keepDomainPath: true, stateStore: stateStoreWith(legacy) });

    expect(await clientFor('https://myorg.okta.test/oauth2/a').getUser()).toEqual(legacy.user);
    expect(await clientFor('https://myorg.okta.test/oauth2/b').getUser()).toBeUndefined();
  });

  describe('with keepDomainPath, backchannel logout in resolver mode', () => {
    const issuerA = 'https://bcl.okta.test/oauth2/a';
    const logoutTokenFrom = (issuer: string) =>
      generateToken('bcl.okta.test', 'user_123', '<client_id>', issuer, {
        sid: '<sid>',
        events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
      });

    test('deletes the session of a path issuer, with the verified iss', async () => {
      server.use(
        http.get(`${issuerA}/.well-known/openid-configuration`, () =>
          HttpResponse.json({
            issuer: issuerA,
            authorization_endpoint: `${issuerA}/v1/authorize`,
            token_endpoint: `${issuerA}/v1/token`,
            jwks_uri: `${issuerA}/v1/keys`,
          })
        ),
        http.get(`${issuerA}/v1/keys`, () => HttpResponse.json({ keys: jwks }))
      );
      const stateStore = stateStoreWith();

      await newClient({ domain: () => issuerA, keepDomainPath: true, stateStore }).handleBackchannelLogout(
        await logoutTokenFrom(issuerA)
      );

      expect(stateStore.deleteByLogoutToken).toHaveBeenCalledWith(
        { sid: '<sid>', sub: 'user_123', iss: issuerA },
        undefined
      );
    });

    test('refuses a logout token of another issuer on the same host', async () => {
      const stateStore = stateStoreWith();

      await expect(
        newClient({ domain: () => issuerA, keepDomainPath: true, stateStore }).handleBackchannelLogout(
          await logoutTokenFrom('https://bcl.okta.test/oauth2/b')
        )
      ).rejects.toThrow('Logout token issuer does not match the resolved domain');
      expect(stateStore.deleteByLogoutToken).not.toHaveBeenCalled();
    });
  });

  test('with keepDomainPath, the Enterprise Connect lookup stays at the root of the host', async () => {
    const lookups: string[] = [];
    server.use(
      http.get('https://myorg.okta.test/.well-known/webfinger', ({ request }) => {
        lookups.push(new URL(request.url).pathname);
        return new HttpResponse(null, { status: 404 });
      })
    );

    const result = await newClient({
      domain: 'https://myorg.okta.test/oauth2/default',
      keepDomainPath: true,
    }).startEnterpriseLogin({ email: 'user@keep-domain-path.example' });

    expect(result).toBeNull();
    expect(lookups).toEqual(['/.well-known/webfinger']);
  });

  test('looks up the Enterprise Connect domain over https even when allowInsecureRequests is on', async () => {
    const origin = 'http://localhost:3997';
    useAuthorizationServer(origin, `${origin}/`, `${origin}/.well-known/openid-configuration`);
    const lookups: string[] = [];
    server.use(
      http.get('https://localhost:3997/.well-known/webfinger', ({ request }) => {
        const url = new URL(request.url);
        lookups.push(url.origin + url.pathname);
        return HttpResponse.json({
          subject: url.searchParams.get('resource'),
          links: [{ rel: 'http://openid.net/specs/connect/1.0/issuer', href: `${origin}/` }],
        });
      })
    );

    const url = await newClient({
      domain: origin,
      allowInsecureRequests: true,
      enterpriseConnect: true,
      stateStore: undefined,
    }).startEnterpriseLogin({ email: 'user@insecure-webfinger.example' });

    expect(lookups).toEqual(['https://localhost:3997/.well-known/webfinger']);
    expect(url).not.toBeNull();
    expect(url!.origin + url!.pathname).toBe(`${origin}/authorize`);
  });
});



describe('completeInteractiveLogin - max_age', () => {
  const now = () => Math.floor(Date.now() / 1000);

  const loginTokenResponse = () =>
    new TokenResponse(
      accessToken,
      now() + 500,
      '<id_token_new>',
      '<refresh_token_new>',
      '<scope>',
      asIdTokenClaims({ iss: `https://${domain}/`, sub: 'user_123', iat: now(), exp: now() + 500 })
    );

  const setup = (transaction: Record<string, unknown> = {}) => {
    const stateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    const transactionStore = {
      get: vi.fn().mockResolvedValue({ codeVerifier: '<code_verifier>', domain, ...transaction }),
      set: vi.fn(),
      delete: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore,
      stateStore,
    });
    return { serverClient, stateStore };
  };

  const callbackUrl = () => new URL(`https://${domain}?code=123`);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('startInteractiveLogin stores the effective max_age in the transaction', async () => {
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      authorizationParams: { redirect_uri: '/callback', max_age: 600 },
      transactionStore,
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await serverClient.startInteractiveLogin();
    await serverClient.startInteractiveLogin({ authorizationParams: { max_age: '300' } });

    expect(transactionStore.set.mock.calls[0]![1]).toStrictEqual(expect.objectContaining({ maxAge: 600 }));
    expect(transactionStore.set.mock.calls[1]![1]).toStrictEqual(expect.objectContaining({ maxAge: 300 }));
  });

  test.each([
    [0, 0],
    ['0', 0],
    [300, 300],
    [' 300 ', 300],
    ['300', 300],
    ['007', 7],
    ['', undefined],
    ['   ', undefined],
    ['abc', undefined],
    [-5, undefined],
    ['-5', undefined],
    [NaN, undefined],
    [Infinity, undefined],
    [true, undefined],
    ['.5', undefined],
    ['1e3', undefined],
    ['0x10', undefined],
    ['1.0', undefined],
    [1.5, undefined],
    ['9007199254740993', undefined],
    [1e21, undefined],
  ])('startInteractiveLogin stores max_age %j as %j', async (maxAge, expected) => {
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      authorizationParams: { redirect_uri: '/callback' },
      transactionStore,
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await serverClient.startInteractiveLogin({ authorizationParams: { max_age: maxAge as unknown as number } });

    const stored = transactionStore.set.mock.calls[0]![1];
    if (expected === undefined) {
      expect(stored).not.toHaveProperty('maxAge');
    } else {
      expect(stored.maxAge).toBe(expected);
    }
  });

  test.each(['startLinkUser', 'startUnlinkUser'] as const)(
    '%s sends the client-level max_age but does not enforce it at callback',
    async (method) => {
      const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
      const stateStore = {
        get: vi.fn().mockResolvedValue({ user: { sub: '<sub>' }, idToken: '<id_token>' }),
        set: vi.fn(),
        delete: vi.fn(),
        deleteByLogoutToken: vi.fn(),
      };
      const serverClient = new ServerClient({
        domain,
        clientId: '<client_id>',
        clientSecret: '<client_secret>',
        authorizationParams: { redirect_uri: '/callback', max_age: 300 },
        transactionStore,
        stateStore,
      });

      const url =
        method === 'startLinkUser'
          ? await serverClient.startLinkUser({ connection: '<connection>', connectionScope: '<connection_scope>' })
          : await serverClient.startUnlinkUser({ connection: '<connection>' });

      expect(url.searchParams.get('max_age')).toBe('300');
      expect(transactionStore.set.mock.calls[0]![1]).not.toHaveProperty('maxAge');
    }
  );

  test('startInteractiveLogin stores no max_age when none is sent', async () => {
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      authorizationParams: { redirect_uri: '/callback' },
      transactionStore,
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await serverClient.startInteractiveLogin();

    expect(transactionStore.set.mock.calls[0]![1]).not.toHaveProperty('maxAge');
  });

  test.each([3600, 'abc'])(
    'startInteractiveLogin stores the max_age it sent when the caller changes it to %j while the request is pending',
    async (changed) => {
      const params: { max_age: unknown } = { max_age: 300 };
      let sentMaxAge: string | null | undefined;
      server.use(
        http.post(mockOpenIdConfiguration.pushed_authorization_request_endpoint, async ({ request }) => {
          sentMaxAge = new URLSearchParams(await request.text()).get('max_age');
          params.max_age = changed;
          return HttpResponse.json({ request_uri: 'request_uri_123', expires_in: 60 }, { status: 201 });
        })
      );
      const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
      const serverClient = new ServerClient({
        domain,
        clientId: '<client_id>',
        clientSecret: '<client_secret>',
        authorizationParams: { redirect_uri: '/callback' },
        transactionStore,
        stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
      });

      await serverClient.startInteractiveLogin({
        pushedAuthorizationRequests: true,
        authorizationParams: params as { max_age: number },
      });

      expect(sentMaxAge).toBe('300');
      expect(transactionStore.set.mock.calls[0]![1]).toStrictEqual(expect.objectContaining({ maxAge: 300 }));
    }
  );

  test('completeInteractiveLogin passes the transaction max_age to getTokenByCode', async () => {
    const spy = vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(loginTokenResponse());
    const { serverClient } = setup({ maxAge: 300 });

    await serverClient.completeInteractiveLogin(callbackUrl());

    expect(spy).toHaveBeenCalledWith(expect.any(URL), expect.objectContaining({ maxAge: 300 }), undefined);
  });

  test('completeInteractiveLogin rejects with TokenByCodeError and saves nothing when auth_time is missing and max_age was sent', async () => {
    // The default mocked token endpoint returns an ID token without `auth_time`.
    const { serverClient, stateStore } = setup({ maxAge: 300 });

    await expect(serverClient.completeInteractiveLogin(callbackUrl())).rejects.toThrowError(
      expect.objectContaining({ name: 'TokenByCodeError', statusCode: 200 })
    );
    expect(stateStore.set).not.toHaveBeenCalled();
  });

  test('completeInteractiveLogin is unchanged without max_age', async () => {
    const { serverClient, stateStore } = setup();

    await serverClient.completeInteractiveLogin(callbackUrl());

    expect(stateStore.set).toHaveBeenCalled();
  });
});



describe('httpTimeout', () => {
  // Each test uses its own domain, so discovery is not served from the shared cache.
  let domainCounter = 0;
  const nextDomain = () => `timeout-${++domainCounter}.auth0.local`;

  const useSlowDiscovery = (timeoutDomain: string, delayMs: number) =>
    server.use(
      http.get(`https://${timeoutDomain}/.well-known/openid-configuration`, async () => {
        await delay(delayMs);
        return HttpResponse.json({
          issuer: `https://${timeoutDomain}/`,
          authorization_endpoint: `https://${timeoutDomain}/authorize`,
          token_endpoint: `https://${timeoutDomain}/oauth/token`,
          jwks_uri: `https://${timeoutDomain}/.well-known/jwks.json`,
        });
      })
    );

  const makeClient = (
    clientDomain: string | (() => Promise<string>),
    extra: Partial<ConstructorParameters<typeof ServerClient>[0]> = {}
  ) =>
    new ServerClient({
      domain: clientDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      authorizationParams: { redirect_uri: '/callback' },
      transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
      stateStore: new DefaultStateStore({ secret: '<secret>' }),
      ...extra,
    });

  // Resolves with how long `promise` took to be rejected.
  const timeRejection = async (promise: Promise<unknown>) => {
    const started = Date.now();
    await expect(promise).rejects.toBeDefined();
    return Date.now() - started;
  };

  test('reaches the AuthClient in static-domain mode', async () => {
    const timeoutDomain = nextDomain();
    useSlowDiscovery(timeoutDomain, 1000);
    const serverClient = makeClient(timeoutDomain, { httpTimeout: 100 });

    expect(await timeRejection(serverClient.startInteractiveLogin())).toBeLessThan(800);
  });

  test('reaches the AuthClient in resolver-function mode', async () => {
    const timeoutDomain = nextDomain();
    useSlowDiscovery(timeoutDomain, 1000);
    const serverClient = makeClient(() => Promise.resolve(timeoutDomain), { httpTimeout: 100 });

    expect(await timeRejection(serverClient.startInteractiveLogin())).toBeLessThan(800);
  });

  test('startEnterpriseLogin passes it to the domain lookup, and a slow lookup means not federated', async () => {
    const timeoutDomain = nextDomain();
    server.use(
      http.get(`https://${timeoutDomain}/.well-known/webfinger`, async () => {
        await delay(1000);
        return new HttpResponse(null, { status: 200 });
      })
    );
    const isFederatedSpy = vi.spyOn(Auth0AuthJs, 'isFederatedDomain');
    const serverClient = makeClient(timeoutDomain, {
      httpTimeout: 100,
      enterpriseConnect: true,
      stateStore: undefined,
    });
    const started = Date.now();

    const url = await serverClient.startEnterpriseLogin({ email: 'jane@acme.com' });

    expect(url).toBeNull();
    expect(Date.now() - started).toBeLessThan(800);
    expect(isFederatedSpy).toHaveBeenCalledWith(
      timeoutDomain,
      'acme.com',
      expect.objectContaining({ httpTimeout: 100 })
    );
    isFederatedSpy.mockRestore();
  });

  test.each([0, -1, NaN, Infinity, -Infinity, 1500.5, 0.5, '1000', null, true, {}])(
    'rejects httpTimeout %s at construction, in both domain modes',
    (value) => {
      const httpTimeout = value as unknown as number;
      const expected = new InvalidConfigurationError('httpTimeout must be a positive integer (milliseconds)');

      expect(() => makeClient(domain, { httpTimeout })).toThrow(expected);
      expect(() => makeClient(() => Promise.resolve(domain), { httpTimeout })).toThrow(expected);
      expect(() => makeClient(domain, { httpTimeout })).toThrow(InvalidConfigurationError);
    }
  );

  test.each([1, 2147483647, 2592000000, Number.MAX_SAFE_INTEGER])(
    'accepts httpTimeout %s at construction, in both domain modes',
    (httpTimeout) => {
      expect(() => makeClient(domain, { httpTimeout })).not.toThrow();
      expect(() => makeClient(() => Promise.resolve(domain), { httpTimeout })).not.toThrow();
    }
  );

  test('re-exports the rule and the wrapper from auth0-auth-js', async () => {
    const mod = await import('./index.js');

    expect(mod.isValidHttpTimeout).toBe(Auth0AuthJs.isValidHttpTimeout);
    expect(mod.createTimeoutFetch).toBe(Auth0AuthJs.createTimeoutFetch);
  });
});

describe('logout URL options', () => {
  let domainCounter = 0;

  /** A domain of its own with discovery and revocation mocked, so no cached discovery leaks between tests. */
  const mockTenant = () => {
    domainCounter += 1;
    const tenant = `logout-${domainCounter}.auth0.local`;
    const revoked: string[] = [];
    server.use(
      http.get(`https://${tenant}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `https://${tenant}/`,
          authorization_endpoint: `https://${tenant}/authorize`,
          token_endpoint: `https://${tenant}/oauth/token`,
          end_session_endpoint: `https://${tenant}/oidc/logout`,
          revocation_endpoint: `https://${tenant}/oauth/revoke`,
          jwks_uri: `https://${tenant}/.well-known/jwks.json`,
        })
      ),
      http.post(`https://${tenant}/oauth/revoke`, async ({ request }) => {
        revoked.push((await request.formData()).get('token') as string);
        return new HttpResponse(null, { status: 200 });
      })
    );
    return { tenant, revoked };
  };

  const logoutOptions = { returnTo: '/test_return_to', state: '<state>' };

  const expectStateWithoutHints = (url: URL) => {
    expect(url.pathname).toBe('/oidc/logout');
    expect(url.searchParams.get('state')).toBe('<state>');
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe('/test_return_to');
    expect(url.searchParams.has('id_token_hint')).toBe(false);
    expect(url.searchParams.has('logout_hint')).toBe(false);
  };

  describe('logout options', () => {
    test('reach the logout url with Enterprise Connect in resolver mode, federated still defaulting to true', async () => {
      const { tenant } = mockTenant();
      const serverClient = new ServerClient({
        domain: () => Promise.resolve(tenant),
        clientId: '<client_id>',
        clientSecret: '<client_secret>',
        enterpriseConnect: true,
        discoveryCache: { ttl: 0 },
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      });

      const url = await serverClient.logout(logoutOptions);
      expect(url.host).toBe(tenant);
      expectStateWithoutHints(url);
      expect(url.searchParams.has('federated')).toBe(true);

      const withoutFederated = await serverClient.logout({ ...logoutOptions, federated: false });
      expect(withoutFederated.searchParams.has('federated')).toBe(false);
    });
  });
});

describe('logout hints', () => {
  const clientId = '<client_id>';
  const stateIdentifier = '__custom_id';

  type JarOptions = { jar: Record<string, string> };

  // A cookie handler that, like the real ones, needs the store options to reach the request and response cookies.
  const jarCookieHandler: CookieHandler<JarOptions> = {
    setCookie: (name, value, _options, storeOptions) => {
      if (!storeOptions) {
        throw new Error('StoreOptions not provided');
      }
      storeOptions.jar[name] = value;
    },
    getCookie: (name, storeOptions) => {
      if (!storeOptions) {
        throw new Error('StoreOptions not provided');
      }
      return storeOptions.jar[name];
    },
    getCookies: (storeOptions) => {
      if (!storeOptions) {
        throw new Error('StoreOptions not provided');
      }
      return storeOptions.jar;
    },
    deleteCookie: (name, storeOptions) => {
      if (!storeOptions) {
        throw new Error('StoreOptions not provided');
      }
      delete storeOptions.jar[name];
    },
  };

  let idTokenWithSid: string;
  let idTokenWithoutSid: string;
  let idTokenForOtherClient: string;

  beforeAll(async () => {
    idTokenWithSid = await generateToken(domain, 'user_123', clientId, undefined, { sid: '<sid>' });
    idTokenWithoutSid = await generateToken(domain, 'user_123', clientId);
    idTokenForOtherClient = await generateToken(domain, 'user_123', '<other_client_id>', undefined, { sid: '<sid>' });
  });

  const sessionWith = (overrides: Partial<StateData> = {}): StateData => ({
    user: { sub: 'user_123' },
    idToken: idTokenWithSid,
    refreshToken: undefined,
    tokenSets: [],
    domain,
    internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    ...overrides,
  });

  const createStore = async (session?: StateData) => {
    const stateStore = new DefaultStateStore({ secret: '<secret>' });
    if (session) {
      await stateStore.set('__a0_session', session);
    }
    return stateStore;
  };

  const createServerClient = (stateStore: StateStore) =>
    new ServerClient({
      domain,
      clientId,
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });

  const createResolverClient = (resolvedDomain: string, stateStore: StateStore) =>
    new ServerClient({
      domain: vi.fn().mockResolvedValue(resolvedDomain),
      clientId,
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });

  const createMockStore = (session: StateData | undefined) => ({
    get: vi.fn().mockResolvedValue(session),
    set: vi.fn(),
    delete: vi.fn().mockResolvedValue(undefined),
    deleteByLogoutToken: vi.fn(),
  });

  const mockResolverDomain = (resolverDomain: string) =>
    server.use(
      http.get(`https://${resolverDomain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `https://${resolverDomain}/`,
          authorization_endpoint: `https://${resolverDomain}/authorize`,
          token_endpoint: `https://${resolverDomain}/token`,
          end_session_endpoint: `https://${resolverDomain}/logout`,
          jwks_uri: `https://${resolverDomain}/.well-known/jwks.json`,
        })
      )
    );

  const expectNoHints = (url: URL) => {
    expect(url.pathname).toBe('/logout');
    expect(url.searchParams.has('id_token_hint')).toBe(false);
    expect(url.searchParams.has('logout_hint')).toBe(false);
    expect(url.searchParams.size).toBe(2);
  };

  describe("hint: 'id_token_hint'", () => {
    test('should add the id_token_hint of the session to the logout url', async () => {
      const serverClient = createServerClient(await createStore(sessionWith()));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.pathname).toBe('/logout');
      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(url.searchParams.get('client_id')).toBe(clientId);
      expect(url.searchParams.get('post_logout_redirect_uri')).toBe('/after-logout');
      expect(url.searchParams.has('logout_hint')).toBe(false);
      expect(url.searchParams.size).toBe(3);
    });

    test('should add the id_token_hint when hint is id_token_hint', async () => {
      const serverClient = createServerClient(await createStore(sessionWith()));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(url.searchParams.has('logout_hint')).toBe(false);
    });

    test('should still clear the session when it adds the id_token_hint', async () => {
      const stateStore = await createStore(sessionWith());
      const serverClient = createServerClient(stateStore);

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      await expect(stateStore.get('__a0_session')).resolves.toBeUndefined();
    });

    test('should add the id_token_hint next to the federated parameter', async () => {
      const serverClient = createServerClient(await createStore(sessionWith()));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint', federated: true });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(url.searchParams.has('federated')).toBe(true);
      expect(url.searchParams.size).toBe(4);
    });

    test('should add the id_token_hint when the ID token has no sid', async () => {
      const serverClient = createServerClient(await createStore(sessionWith({ idToken: idTokenWithoutSid })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithoutSid);
      expect(url.searchParams.has('logout_hint')).toBe(false);
      expect(url.searchParams.size).toBe(3);
    });

    test('should send the session id as logout_hint when the ID token was issued to another application', async () => {
      const serverClient = createServerClient(await createStore(sessionWith({ idToken: idTokenForOtherClient })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('logout_hint')).toBe('<sid>');
      expect(url.searchParams.has('id_token_hint')).toBe(false);
    });

    test('should send the session id as logout_hint when the session has no ID token', async () => {
      const serverClient = createServerClient(await createStore(sessionWith({ idToken: undefined })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('logout_hint')).toBe('<sid>');
      expect(url.searchParams.has('id_token_hint')).toBe(false);
    });

    test('should add the id_token_hint when the ID token has no sid and the session has no session id', async () => {
      // A passkey or passwordless login: Auth0 accepts the token, skips the prompt and ends the session of its cookie.
      const session = sessionWith({
        idToken: idTokenWithoutSid,
        internal: { sid: undefined as unknown as string, createdAt: Math.floor(Date.now() / 1000) },
      });
      const serverClient = createServerClient(await createStore(session));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithoutSid);
      expect(url.searchParams.has('logout_hint')).toBe(false);
      expect(url.searchParams.size).toBe(3);
    });

    test('should add the id_token_hint when the sid of the ID token and the session id are empty strings', async () => {
      const idTokenWithEmptySid = await generateToken(domain, 'user_123', clientId, undefined, { sid: '' });
      const session = sessionWith({
        idToken: idTokenWithEmptySid,
        internal: { sid: '', createdAt: Math.floor(Date.now() / 1000) },
      });
      const serverClient = createServerClient(await createStore(session));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithEmptySid);
      expect(url.searchParams.has('logout_hint')).toBe(false);
    });

    test('should add the id_token_hint when the ID token has no sid and the session has no internal data', async () => {
      const session = sessionWith({
        idToken: idTokenWithoutSid,
        internal: undefined as unknown as StateData['internal'],
      });
      const serverClient = createServerClient(await createStore(session));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithoutSid);
      expect(url.searchParams.has('logout_hint')).toBe(false);
    });

    test('should not add a hint when no sid is known and the ID token was issued to another application', async () => {
      const idToken = await generateToken(domain, 'user_123', '<other_client_id>');
      const session = sessionWith({
        idToken,
        internal: { sid: undefined as unknown as string, createdAt: Math.floor(Date.now() / 1000) },
      });
      const serverClient = createServerClient(await createStore(session));

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
    });

    test('should not add a hint when no sid is known and the ID token has no audience', async () => {
      const idToken = await generateToken(domain, 'user_123', undefined);
      const session = sessionWith({
        idToken,
        internal: { sid: undefined as unknown as string, createdAt: Math.floor(Date.now() / 1000) },
      });
      const serverClient = createServerClient(await createStore(session));

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
    });

    test('should not add a hint when no sid is known and the ID token cannot be decoded', async () => {
      const session = sessionWith({
        idToken: 'not-a-jwt',
        internal: { sid: undefined as unknown as string, createdAt: Math.floor(Date.now() / 1000) },
      });
      const serverClient = createServerClient(await createStore(session));

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
    });

    test('should not add a hint when there is no session', async () => {
      const serverClient = createServerClient(await createStore());

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
    });

    test('should ignore an ID token and a session id that are not strings', async () => {
      const session = sessionWith({
        idToken: 42 as unknown as string,
        internal: { sid: {} as unknown as string, createdAt: Math.floor(Date.now() / 1000) },
      });
      const serverClient = createServerClient(await createStore(session));

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
    });

    test('should send the session id as logout_hint when the ID token has no audience', async () => {
      const idToken = await generateToken(domain, 'user_123', undefined, undefined, { sid: '<sid>' });
      const serverClient = createServerClient(await createStore(sessionWith({ idToken })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('logout_hint')).toBe('<sid>');
      expect(url.searchParams.has('id_token_hint')).toBe(false);
    });

    test('should send the session id as logout_hint when the audience of the ID token is a list', async () => {
      const idToken = await generateToken(domain, 'user_123', undefined, undefined, {
        sid: '<sid>',
        aud: [clientId, '<other_client_id>'],
      });
      const serverClient = createServerClient(await createStore(sessionWith({ idToken })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('logout_hint')).toBe('<sid>');
      expect(url.searchParams.has('id_token_hint')).toBe(false);
    });

    test('should add the id_token_hint when the sid claim is not a string', async () => {
      const idToken = await generateToken(domain, 'user_123', clientId, undefined, { sid: 42 });
      const serverClient = createServerClient(await createStore(sessionWith({ idToken })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idToken);
      expect(url.searchParams.has('logout_hint')).toBe(false);
    });

    test('should still add the id_token_hint when the session has no internal data', async () => {
      const session = sessionWith({ internal: undefined as unknown as StateData['internal'] });
      const serverClient = createServerClient(await createStore(session));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
    });
  });

  describe('with a hint that is not supported', () => {
    test.each([['None'], [false], ['']])('should send no hint, and still clear the session, for %j', async (hint) => {
      const stateStore = await createStore(sessionWith());
      const serverClient = createServerClient(stateStore);

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: hint as never });

      expectNoHints(url);
      await expect(stateStore.get('__a0_session')).resolves.toBeUndefined();
    });
  });

  describe('hint: logout_hint', () => {
    test('should send the sid of the ID token as logout_hint instead of the id_token_hint', async () => {
      const serverClient = createServerClient(await createStore(sessionWith()));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' });

      expect(url.pathname).toBe('/logout');
      expect(url.searchParams.get('logout_hint')).toBe('<sid>');
      expect(url.searchParams.has('id_token_hint')).toBe(false);
      expect(url.searchParams.size).toBe(3);
    });

    test('should prefer the sid of the ID token over the older session id', async () => {
      const newerIdToken = await generateToken(domain, 'user_123', clientId, undefined, {
        sid: '<sid_after_new_login>',
      });
      const serverClient = createServerClient(await createStore(sessionWith({ idToken: newerIdToken })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' });

      expect(url.searchParams.get('logout_hint')).toBe('<sid_after_new_login>');
    });

    test('should use the session id when the ID token has no sid', async () => {
      const serverClient = createServerClient(await createStore(sessionWith({ idToken: idTokenWithoutSid })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' });

      expect(url.searchParams.get('logout_hint')).toBe('<sid>');
    });

    test('should use the sid of the ID token when the session has no internal data', async () => {
      const session = sessionWith({ internal: undefined as unknown as StateData['internal'] });
      const stateStore = await createStore(session);
      const serverClient = createServerClient(stateStore);

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' });

      expect(url.searchParams.get('logout_hint')).toBe('<sid>');
      await expect(stateStore.get('__a0_session')).resolves.toBeUndefined();
    });

    test('should not add a hint when the session has no internal data and the ID token has no sid', async () => {
      const session = sessionWith({
        idToken: idTokenWithoutSid,
        internal: undefined as unknown as StateData['internal'],
      });
      const serverClient = createServerClient(await createStore(session));

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' }));
    });

    test('should add the logout_hint next to the federated parameter', async () => {
      const serverClient = createServerClient(await createStore(sessionWith()));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint', federated: true });

      expect(url.searchParams.get('logout_hint')).toBe('<sid>');
      expect(url.searchParams.has('federated')).toBe(true);
      expect(url.searchParams.size).toBe(4);
    });

    test('should not add a hint when no session id is known', async () => {
      const session = sessionWith({
        idToken: idTokenWithoutSid,
        internal: { sid: undefined as unknown as string, createdAt: Math.floor(Date.now() / 1000) },
      });
      const serverClient = createServerClient(await createStore(session));

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' }));
    });

    test('should not add a hint when there is no session', async () => {
      const serverClient = createServerClient(await createStore());

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' }));
    });

    test('should keep a session id with special characters in a single logout_hint parameter', async () => {
      const hostile = '&client_id=evil#fragment';
      const hostileIdToken = await generateToken(domain, 'user_123', clientId, undefined, { sid: hostile });
      const serverClient = createServerClient(await createStore(sessionWith({ idToken: hostileIdToken })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' });

      expect(url.searchParams.getAll('logout_hint')).toEqual([hostile]);
      expect(url.searchParams.getAll('client_id')).toEqual([clientId]);
      expect(url.searchParams.size).toBe(3);
      expect(url.hash).toBe('');
    });
  });

  describe('hint: none', () => {
    test('should not add a hint and still clear the session', async () => {
      const stateStore = await createStore(sessionWith());
      const serverClient = createServerClient(stateStore);

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'none' }));
      await expect(stateStore.get('__a0_session')).resolves.toBeUndefined();
    });
  });

  describe('single domain', () => {
    test('should still log out and build the url when the session cannot be read', async () => {
      const mockStateStore = createMockStore(undefined);
      mockStateStore.get.mockRejectedValue(new Error('store unavailable'));
      const serverClient = createServerClient(mockStateStore);

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(mockStateStore.delete).toHaveBeenCalled();
      expectNoHints(url);
    });

    test('should revoke the refresh token, then clear the session, and still add the hint', async () => {
      const revocationEndpoint = `https://${domain}/oauth/revoke`;
      const ops: string[] = [];
      server.use(
        http.get(`https://${domain}/.well-known/openid-configuration`, () =>
          HttpResponse.json({ ...mockOpenIdConfiguration, revocation_endpoint: revocationEndpoint })
        ),
        http.post(revocationEndpoint, () => {
          ops.push('revoke');
          return new HttpResponse(null, { status: 200 });
        })
      );
      const mockStateStore = createMockStore(sessionWith({ refreshToken: '<refresh_token>' }));
      mockStateStore.delete.mockImplementation(async () => {
        ops.push('delete');
      });
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret: '<client_secret>',
        discoveryCache: { ttl: 0 },
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
        stateStore: mockStateStore,
      });

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(ops).toEqual(['revoke', 'delete']);
      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
    });

    // Records the refresh token of each revocation request.
    const recordRevocations = () => {
      const revocationEndpoint = `https://${domain}/oauth/revoke`;
      const revoked: (string | null)[] = [];
      server.use(
        http.get(`https://${domain}/.well-known/openid-configuration`, () =>
          HttpResponse.json({ ...mockOpenIdConfiguration, revocation_endpoint: revocationEndpoint })
        ),
        http.post(revocationEndpoint, async ({ request }) => {
          revoked.push(new URLSearchParams(await request.text()).get('token'));
          return new HttpResponse(null, { status: 200 });
        })
      );
      return revoked;
    };

    const createRevokingClient = (stateStore: StateStore) =>
      new ServerClient({
        domain,
        clientId,
        clientSecret: '<client_secret>',
        discoveryCache: { ttl: 0 },
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
        stateStore,
      });

    test.each([undefined, 'none'] as const)(
      'should send no hint and read the session once, for the revocation, with hint %s',
      async (hint) => {
        const revoked = recordRevocations();
        const mockStateStore = createMockStore(sessionWith({ refreshToken: '<refresh_token>' }));

        const url = await createRevokingClient(mockStateStore).logout({ returnTo: '/after-logout', ...(hint && { hint }) });

        expectNoHints(url);
        expect(mockStateStore.get).toHaveBeenCalledTimes(1);
        expect(revoked).toEqual(['<refresh_token>']);
      }
    );

    test('should read the session once with a hint, and revoke the refresh token from that read', async () => {
      const revoked = recordRevocations();
      const mockStateStore = createMockStore(sessionWith({ refreshToken: '<refresh_token>' }));

      const url = await createRevokingClient(mockStateStore).logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(mockStateStore.get).toHaveBeenCalledTimes(1);
      expect(revoked).toEqual(['<refresh_token>']);
    });

    test('should still revoke the refresh token when the first session read fails', async () => {
      const revocationEndpoint = `https://${domain}/oauth/revoke`;
      let revoked = false;
      server.use(
        http.get(`https://${domain}/.well-known/openid-configuration`, () =>
          HttpResponse.json({ ...mockOpenIdConfiguration, revocation_endpoint: revocationEndpoint })
        ),
        http.post(revocationEndpoint, () => {
          revoked = true;
          return new HttpResponse(null, { status: 200 });
        })
      );
      const mockStateStore = createMockStore(sessionWith({ refreshToken: '<refresh_token>' }));
      mockStateStore.get.mockRejectedValueOnce(new Error('store unavailable'));
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret: '<client_secret>',
        discoveryCache: { ttl: 0 },
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
        stateStore: mockStateStore,
      });

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(revoked).toBe(true);
      expect(mockStateStore.delete).toHaveBeenCalled();
      expectNoHints(url);
    });

    test('should not add a hint when the session belongs to another Auth0 domain', async () => {
      const stateStore = await createStore(sessionWith({ domain: 'other.local' }));
      const serverClient = createServerClient(stateStore);

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
      await expect(stateStore.get('__a0_session')).resolves.toBeUndefined();
    });

    test('should add the hint when the session has no stored domain', async () => {
      const serverClient = createServerClient(await createStore(sessionWith({ domain: undefined })));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
    });

    test('should still log out, without a hint, when the stored domain of the session is not valid', async () => {
      const stateStore = await createStore(sessionWith({ domain: 'not a host' }));
      const serverClient = createServerClient(stateStore);

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
      await expect(stateStore.get('__a0_session')).resolves.toBeUndefined();
    });

    test('should not add a hint to the v2 logout url', async () => {
      server.use(
        http.get(`https://${domain}/.well-known/openid-configuration`, () =>
          HttpResponse.json(
            Object.fromEntries(
              Object.entries(mockOpenIdConfiguration).filter(([key]) => key !== 'end_session_endpoint')
            )
          )
        )
      );
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret: '<client_secret>',
        discoveryCache: { ttl: 0 },
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
        stateStore: await createStore(sessionWith()),
      });

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.pathname).toBe('/v2/logout');
      expect(url.searchParams.has('id_token_hint')).toBe(false);
      expect(url.searchParams.has('logout_hint')).toBe(false);
      expect(url.searchParams.size).toBe(2);
    });
  });

  describe('resolver mode', () => {
    test('should add the id_token_hint when the session belongs to the resolved domain', async () => {
      const mockStateStore = createMockStore(sessionWith());
      const serverClient = createResolverClient(domain, mockStateStore);

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(mockStateStore.delete).toHaveBeenCalled();
    });

    test('should add the logout_hint when the session belongs to the resolved domain and hint is logout_hint', async () => {
      const serverClient = createResolverClient(domain, createMockStore(sessionWith()));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' });

      expect(url.searchParams.get('logout_hint')).toBe('<sid>');
      expect(url.searchParams.has('id_token_hint')).toBe(false);
    });

    test('should not add a hint when the session belongs to a different domain', async () => {
      mockResolverDomain('resolver.local');
      const mockStateStore = createMockStore(sessionWith({ domain: 'session.local' }));
      const serverClient = createResolverClient('resolver.local', mockStateStore);

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' });

      expect(url.host).toBe('resolver.local');
      expectNoHints(url);
      expect(mockStateStore.delete).not.toHaveBeenCalled();
    });

    test('should not add a hint when the session has no domain and no issuer', async () => {
      const mockStateStore = createMockStore(
        sessionWith({ domain: undefined, user: { sub: 'user_123' }, idToken: undefined })
      );
      const serverClient = createResolverClient(domain, mockStateStore);

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
      expect(mockStateStore.delete).not.toHaveBeenCalled();
    });

    test('should take the domain of an older session without one from its issuer', async () => {
      const mockStateStore = createMockStore(
        sessionWith({ domain: undefined, user: { sub: 'user_123', iss: `https://${domain}/` } })
      );
      const serverClient = createResolverClient(domain, mockStateStore);

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(mockStateStore.delete).toHaveBeenCalled();
    });

    test('should not add a hint when the issuer of an older session without a domain is another domain', async () => {
      mockResolverDomain('resolver.local');
      const mockStateStore = createMockStore(
        sessionWith({ domain: undefined, user: { sub: 'user_123', iss: 'https://session.local/' } })
      );
      const serverClient = createResolverClient('resolver.local', mockStateStore);

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
      expect(mockStateStore.delete).not.toHaveBeenCalled();
    });

    test('should not add a hint when there is no session', async () => {
      const serverClient = createResolverClient(domain, createMockStore(undefined));

      expectNoHints(await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }));
    });
  });

  describe('with stores that need the store options', () => {
    test('should read the session of a stateless store with the store options and a custom identifier', async () => {
      const storeOptions: JarOptions = { jar: {} };
      const stateStore = new StatelessStateStore<JarOptions>({ secret: '<secret>' }, jarCookieHandler);
      await stateStore.set(stateIdentifier, sessionWith(), false, storeOptions);
      expect(Object.keys(storeOptions.jar).length).toBeGreaterThan(0);
      const serverClient = new ServerClient<JarOptions>({
        domain,
        clientId,
        clientSecret: '<client_secret>',
        stateIdentifier,
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
        stateStore,
      });

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }, storeOptions);

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(storeOptions.jar).toEqual({});
    });

    test('should read the session of a stateful store with the store options and a custom identifier', async () => {
      const storeOptions: JarOptions = { jar: {} };
      const sessions = new Map<string, StateData>();
      const sessionStore: SessionStore<JarOptions> = {
        get: async (id) => sessions.get(id),
        set: async (id, data) => {
          sessions.set(id, data);
        },
        delete: async (id) => {
          sessions.delete(id);
        },
        deleteByLogoutToken: async () => {},
      };
      const stateStore = new StatefulStateStore<JarOptions>(
        { secret: '<secret>', store: sessionStore },
        jarCookieHandler
      );
      await stateStore.set(stateIdentifier, sessionWith(), false, storeOptions);
      expect(sessions.size).toBe(1);
      const serverClient = new ServerClient<JarOptions>({
        domain,
        clientId,
        clientSecret: '<client_secret>',
        stateIdentifier,
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
        stateStore,
      });

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' }, storeOptions);

      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(sessions.size).toBe(0);
      expect(storeOptions.jar).toEqual({});
    });
  });

  describe('after a login', () => {
    test('should send the ID token that the login stored, and its sid as logout_hint', async () => {
      const loginIdToken = await generateToken(domain, 'user_123', clientId, undefined, { sid: '<login_sid>' });
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, () =>
          HttpResponse.json({
            access_token: 'access_token',
            id_token: loginIdToken,
            expires_in: 60,
            token_type: 'Bearer',
            scope: 'openid',
          })
        )
      );
      const stateStore = await createStore();
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret: '<client_secret>',
        transactionStore: {
          get: vi.fn().mockResolvedValue({ codeVerifier: 'test-code-verifier' }),
          set: vi.fn(),
          delete: vi.fn(),
        },
        stateStore,
      });
      await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

      const withIdToken = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });
      expect(withIdToken.searchParams.get('id_token_hint')).toBe(loginIdToken);

      // The first logout cleared the session, so log in again to check the other hint.
      await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));
      const withSessionId = await serverClient.logout({ returnTo: '/after-logout', hint: 'logout_hint' });
      expect(withSessionId.searchParams.get('logout_hint')).toBe('<login_sid>');
    });
  });

  describe('state and strategy', () => {
    test('should forward state next to the hint', async () => {
      const serverClient = createServerClient(await createStore(sessionWith()));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint', state: '<state>' });

      expect(url.searchParams.get('state')).toBe('<state>');
      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(url.searchParams.size).toBe(4);
    });

    test('should forward state in resolver mode, with and without a session', async () => {
      for (const session of [sessionWith(), undefined]) {
        const serverClient = createResolverClient(domain, createMockStore(session));

        const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint', state: '<state>' });

        expect(url.searchParams.get('state')).toBe('<state>');
        expect(url.searchParams.has('id_token_hint')).toBe(session !== undefined);
      }
    });

    test("should build the v2 logout url without hints or state for strategy 'v2', and still clear the session", async () => {
      const stateStore = await createStore(sessionWith());
      const serverClient = createServerClient(stateStore);

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint', state: '<state>', strategy: 'v2' });

      expect(url.pathname).toBe('/v2/logout');
      expect([...url.searchParams.keys()].sort()).toEqual(['client_id', 'returnTo']);
      await expect(stateStore.get('__a0_session')).resolves.toBeUndefined();
    });

    test("should use the end_session_endpoint for strategy 'oidc'", async () => {
      const serverClient = createServerClient(await createStore(sessionWith()));

      const url = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint', strategy: 'oidc' });

      expect(url.pathname).toBe('/logout');
      expect(url.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
    });

    test("should throw for strategy 'oidc' when the tenant has no end_session_endpoint, after clearing the session", async () => {
      server.use(
        http.get(`https://${domain}/.well-known/openid-configuration`, () =>
          HttpResponse.json(
            Object.fromEntries(
              Object.entries(mockOpenIdConfiguration).filter(([key]) => key !== 'end_session_endpoint')
            )
          )
        )
      );
      const stateStore = await createStore(sessionWith());
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret: '<client_secret>',
        discoveryCache: { ttl: 0 },
        transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
        stateStore,
      });

      const error = await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint', strategy: 'oidc' }).catch((e: unknown) => e);
      // Catchable through this package's own exports.
      expect(error).toBeInstanceOf(PublicNotSupportedError);
      expect((error as InstanceType<typeof PublicNotSupportedError>).code).toBe(
        PublicNotSupportedErrorCode.RP_INITIATED_LOGOUT_NOT_SUPPORTED
      );
      await expect(stateStore.get('__a0_session')).resolves.toBeUndefined();
    });

    test('should ignore an idTokenHint and a logoutHint that a JavaScript caller passes', async () => {
      const callerHints = { idTokenHint: '<caller_id_token>', logoutHint: '<caller_sid>' };

      const withDefault = await createServerClient(await createStore(sessionWith())).logout({
        returnTo: '/after-logout',
        ...callerHints,
      } as LogoutOptions);
      expectNoHints(withDefault);

      const withIdTokenHint = await createServerClient(await createStore(sessionWith())).logout({
        returnTo: '/after-logout',
        hint: 'id_token_hint',
        ...callerHints,
      } as LogoutOptions);
      expect(withIdTokenHint.searchParams.get('id_token_hint')).toBe(idTokenWithSid);
      expect(withIdTokenHint.searchParams.has('logout_hint')).toBe(false);

      const withNone = await createServerClient(await createStore(sessionWith())).logout({
        returnTo: '/after-logout',
        hint: 'none',
        ...callerHints,
      } as LogoutOptions);
      expectNoHints(withNone);
    });
  });
});

describe('session domain from the ID token iss (resolver mode)', () => {
  let domainCounter = 0;

  /** A domain of its own with discovery and revocation mocked, so no cached discovery leaks between tests. */
  const mockTenant = () => {
    domainCounter += 1;
    const tenant = `logout-${domainCounter}.auth0.local`;
    const revoked: string[] = [];
    server.use(
      http.get(`https://${tenant}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `https://${tenant}/`,
          authorization_endpoint: `https://${tenant}/authorize`,
          token_endpoint: `https://${tenant}/oauth/token`,
          end_session_endpoint: `https://${tenant}/oidc/logout`,
          revocation_endpoint: `https://${tenant}/oauth/revoke`,
          jwks_uri: `https://${tenant}/.well-known/jwks.json`,
        })
      ),
      http.post(`https://${tenant}/oauth/revoke`, async ({ request }) => {
        revoked.push((await request.formData()).get('token') as string);
        return new HttpResponse(null, { status: 200 });
      })
    );
    return { tenant, revoked };
  };

  const mockStateStore = (stateData?: StateData) => ({
    get: vi.fn().mockResolvedValue(stateData),
    set: vi.fn(),
    delete: vi.fn(),
    deleteByLogoutToken: vi.fn(),
  });

  const createClient = (domainOption: string | (() => Promise<string>), stateStore: StateStore) =>
    new ServerClient({
      domain: domainOption,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });

  const sessionWith = async (
    idTokenIssuerDomain: string | undefined,
    extra: Partial<StateData> = {}
  ): Promise<StateData> => ({
    user: { sub: '<sub>' },
    idToken: idTokenIssuerDomain ? await generateToken(idTokenIssuerDomain, '<sub>', '<client_id>') : undefined,
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() },
    ...extra,
  });

  test('accepts a session with no domain and no user.iss when the ID token iss matches', async () => {
    const { tenant, revoked } = mockTenant();
    const stateData = await sessionWith(tenant);

    const sessionClient = createClient(() => Promise.resolve(tenant), mockStateStore(stateData));
    expect(await sessionClient.getSession()).toBeDefined();

    await createClient(() => Promise.resolve(tenant), mockStateStore(stateData)).revokeRefreshToken();
    expect(revoked).toEqual(['<refresh_token>']);

    const stateStore = mockStateStore(stateData);
    await createClient(() => Promise.resolve(tenant), stateStore).logout({ returnTo: '/test_return_to' });
    expect(stateStore.delete).toHaveBeenCalled();
    expect(revoked).toEqual(['<refresh_token>', '<refresh_token>']);
  });

  test('refuses the session when the ID token iss is another domain', async () => {
    const { tenant, revoked } = mockTenant();
    const stateData = await sessionWith('other.auth0.local');
    const stateStore = mockStateStore(stateData);
    const serverClient = createClient(() => Promise.resolve(tenant), stateStore);

    expect(await serverClient.getSession()).toBeUndefined();
    await serverClient.revokeRefreshToken();
    await serverClient.logout({ returnTo: '/test_return_to' });

    expect(stateStore.delete).not.toHaveBeenCalled();
    expect(revoked).toEqual([]);
  });

  test.each([
    ['no ID token', undefined],
    ['an ID token that does not decode', '<id_token>'],
    ['an ID token whose iss is not a valid URL', 'header.eyJpc3MiOiJodHRwczovL1tiYWQifQ.sig'],
  ])('refuses a session with no domain, no user.iss and %s', async (_, idToken) => {
    const { tenant } = mockTenant();
    const stateData = await sessionWith(undefined, { idToken });
    const stateStore = mockStateStore(stateData);
    const serverClient = createClient(() => Promise.resolve(tenant), stateStore);

    expect(await serverClient.getSession()).toBeUndefined();
    await serverClient.logout({ returnTo: '/test_return_to' });
    expect(stateStore.delete).not.toHaveBeenCalled();
  });

  test('a stored domain wins over the ID token iss', async () => {
    const { tenant } = mockTenant();
    const stateData = await sessionWith(tenant, { domain: 'other.auth0.local' });
    const serverClient = createClient(() => Promise.resolve(tenant), mockStateStore(stateData));

    expect(await serverClient.getSession()).toBeUndefined();
  });

  test('static mode still uses the static domain', async () => {
    const { tenant } = mockTenant();
    const stateData = await sessionWith('other.auth0.local');
    const serverClient = createClient(tenant, mockStateStore(stateData));

    expect(await serverClient.getSession()).toBeDefined();
  });
});

describe('getAccessTokenForConnection - account key', () => {
  const now = () => Math.floor(Date.now() / 1000);

  const exchanged = () => new TokenResponse('<connection_token_new>', now() + 3600, undefined, undefined, '<scope>');

  const entry = (accessToken: string, expiresIn: number, loginHint?: string) => ({
    connection: 'google-oauth2',
    ...(loginHint && { loginHint }),
    accessToken,
    scope: '<scope>',
    expiresAt: now() + expiresIn,
  });

  const session = (overrides: Partial<StateData> = {}): StateData => ({
    user: { sub: 'user_123' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: now() },
    ...overrides,
  });

  /** A state store whose `get` returns whatever was last `set`. */
  const setup = (options: { stored?: StateData } = {}) => {
    let current = options.stored;
    const stateStore = {
      get: vi.fn(async () => current),
      set: vi.fn(async (_identifier: string, stateData: StateData) => {
        current = stateData;
      }),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });
    return { serverClient, stateStore, saved: () => current };
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('account key', () => {
    test('a call without loginHint does not use a hinted entry: it exchanges and appends an unhinted one', async () => {
      const spy = vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockResolvedValue(exchanged());
      const { serverClient, saved } = setup({
        stored: session({ connectionTokenSets: [entry('<work>', 3600, 'work@example.com')] }),
      });

      const result = await serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' });

      expect(spy).toHaveBeenCalledOnce();
      expect(result.accessToken).toBe('<connection_token_new>');
      expect(saved()!.connectionTokenSets!.map((t) => [t.loginHint, t.accessToken])).toEqual([
        ['work@example.com', '<work>'],
        [undefined, '<connection_token_new>'],
      ]);
      expect(saved()!.connectionTokenSets![1]).not.toHaveProperty('loginHint');
    });

    test('an unhinted exchange replaces only the unhinted entry and keeps the hinted ones', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockResolvedValue(exchanged());
      const { serverClient, saved } = setup({
        stored: session({
          connectionTokenSets: [
            entry('<work>', 3600, 'work@example.com'),
            entry('<unhinted_old>', -10),
            entry('<personal>', 3600, 'personal@example.com'),
          ],
        }),
      });

      await serverClient.getAccessTokenForConnection({ connection: 'google-oauth2' });

      expect(saved()!.connectionTokenSets!.map((t) => [t.loginHint, t.accessToken])).toEqual([
        ['work@example.com', '<work>'],
        [undefined, '<connection_token_new>'],
        ['personal@example.com', '<personal>'],
      ]);
    });

    test('a hinted exchange replaces only the entry with that hint', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenForConnection').mockResolvedValue(exchanged());
      const { serverClient, saved } = setup({
        stored: session({
          connectionTokenSets: [entry('<unhinted>', 3600), entry('<work_old>', -10, 'work@example.com')],
        }),
      });

      await serverClient.getAccessTokenForConnection({ connection: 'google-oauth2', loginHint: 'work@example.com' });

      expect(saved()!.connectionTokenSets!.map((t) => [t.loginHint, t.accessToken])).toEqual([
        [undefined, '<unhinted>'],
        ['work@example.com', '<connection_token_new>'],
      ]);
    });
  });
});

describe('getAccessToken - requested scope', () => {
  const configuredScope = 'openid profile offline_access read:orders';
  const now = () => Math.floor(Date.now() / 1000);

  // A state store whose `set` is seen by the next `get`, as a real store's is.
  const createStateStore = (initial: StateData) => {
    let current: StateData | undefined = initial;
    return {
      get: vi.fn(async () => current),
      set: vi.fn(async (_identifier: string, stateData: StateData) => {
        current = stateData;
      }),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
      current: () => current,
    };
  };

  const createClient = (stateStore: ReturnType<typeof createStateStore>, { scope = configuredScope as string | undefined } = {}) =>
    new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      authorizationParams: { scope },
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });

  const session = (tokenSet: Partial<TokenSet>, { refreshToken = '<refresh_token>' as string | undefined } = {}): StateData => ({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken,
    tokenSets: [
      {
        audience: 'default',
        accessToken: '<access_token>',
        scope: 'openid profile read:orders',
        expiresAt: now() + 3600,
        ...tokenSet,
      },
    ],
    internal: { sid: '<sid>', createdAt: now() },
  });

  const refreshResponse = (scope: string) =>
    ({ accessToken: '<new_access_token>', expiresAt: now() + 3600, scope }) as TokenResponse;

  test('serves a token Auth0 granted without a requested scope, with no refresh token, and returns the granted scope only', async () => {
    const stateStore = createStateStore(session({ requestedScope: configuredScope }, { refreshToken: '' }));
    const serverClient = createClient(stateStore);

    const tokenSet = await serverClient.getAccessToken();

    expect(tokenSet).toEqual({
      audience: 'default',
      accessToken: '<access_token>',
      scope: 'openid profile read:orders',
      expiresAt: expect.any(Number),
    });
  });

  test('a token saved before requested scopes existed is matched on its granted scope', async () => {
    const stateStore = createStateStore(session({}, { refreshToken: '' }));
    const serverClient = createClient(stateStore);

    await expect(serverClient.getAccessToken()).rejects.toThrowError(
      'No access token found and a refresh token was not provided. The user needs to re-authenticate.'
    );
  });

  test('sends the call scope merged with the configured scope, and serves the saved token for the same ask', async () => {
    const stateStore = createStateStore(session({ requestedScope: configuredScope }));
    const serverClient = createClient(stateStore);
    const spy = vi
      .spyOn(serverClient.authClient, 'getTokenByRefreshToken')
      .mockResolvedValue(refreshResponse('openid profile read:orders write:orders'));

    await serverClient.getAccessToken({ scope: 'write:orders' });
    await serverClient.getAccessToken({ scope: 'write:orders' });

    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy).toHaveBeenCalledWith(
      { refreshToken: '<refresh_token>', scope: 'openid profile offline_access read:orders write:orders' },
      undefined
    );
    expect(stateStore.current()!.tokenSets).toEqual([
      expect.objectContaining({ accessToken: '<access_token>', requestedScope: configuredScope }),
      expect.objectContaining({
        accessToken: '<new_access_token>',
        scope: 'openid profile read:orders write:orders',
        requestedScope: 'openid profile offline_access read:orders write:orders',
      }),
    ]);
  });

  test('a later ask covered by the saved requested scope does not refresh again', async () => {
    const stateStore = createStateStore(session({ requestedScope: configuredScope }));
    const serverClient = createClient(stateStore);
    const spy = vi
      .spyOn(serverClient.authClient, 'getTokenByRefreshToken')
      .mockResolvedValue(refreshResponse('openid profile read:orders write:orders'));

    await serverClient.getAccessToken({ scope: 'write:orders' });
    await serverClient.getAccessToken({ scope: 'read:orders write:orders' });

    expect(spy).toHaveBeenCalledTimes(1);
  });

  test('mergeScopes: false asks for and sends the call scope alone', async () => {
    const stateStore = createStateStore(session({ requestedScope: configuredScope }));
    const serverClient = createClient(stateStore);
    const spy = vi
      .spyOn(serverClient.authClient, 'getTokenByRefreshToken')
      .mockResolvedValue(refreshResponse('write:orders'));

    await serverClient.getAccessToken({ scope: 'write:orders', mergeScopes: false });

    expect(spy).toHaveBeenCalledWith({ refreshToken: '<refresh_token>', scope: 'write:orders' }, undefined);
    expect(stateStore.current()!.tokenSets[1]).not.toHaveProperty('requestedScope');
  });

  test('without a configured scope, sends the call scope alone', async () => {
    const stateStore = createStateStore(session({}));
    const serverClient = createClient(stateStore, { scope: '' });
    const spy = vi
      .spyOn(serverClient.authClient, 'getTokenByRefreshToken')
      .mockResolvedValue(refreshResponse('write:orders'));

    await serverClient.getAccessToken({ scope: 'write:orders' });

    expect(spy).toHaveBeenCalledWith({ refreshToken: '<refresh_token>', scope: 'write:orders' }, undefined);
  });

  test('a refresh of an expired token keeps it in place, keyed on the requested scope', async () => {
    const stateStore = createStateStore(session({ requestedScope: configuredScope, expiresAt: now() - 10 }));
    const serverClient = createClient(stateStore);
    const spy = vi
      .spyOn(serverClient.authClient, 'getTokenByRefreshToken')
      .mockResolvedValue(refreshResponse('openid profile read:orders'));

    await serverClient.getAccessToken();
    const tokenSet = await serverClient.getAccessToken();

    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy).toHaveBeenCalledWith({ refreshToken: '<refresh_token>' }, undefined);
    expect(tokenSet.accessToken).toBe('<new_access_token>');
    expect(stateStore.current()!.tokenSets).toEqual([
      expect.objectContaining({ accessToken: '<new_access_token>', requestedScope: configuredScope }),
    ]);
  });

  test('fullResponse still bypasses a cached token', async () => {
    const stateStore = createStateStore(session({ requestedScope: configuredScope }));
    const serverClient = createClient(stateStore);
    const spy = vi.spyOn(serverClient.authClient, 'getTokenByRefreshToken');

    await serverClient.getAccessToken({ fullResponse: true });

    expect(spy).toHaveBeenCalledWith(expect.objectContaining({ fullResponse: true }), undefined);
  });
});

describe('login - requested scope', () => {
  test('startInteractiveLogin saves the scope it sends in the transaction', async () => {
    const transactionStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      authorizationParams: { redirect_uri: '/test_redirect_uri', scope: 'profile read:orders' },
      transactionStore,
      stateStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() },
    });

    await serverClient.startInteractiveLogin();

    expect(transactionStore.set).toHaveBeenCalledWith(
      '__a0_tx',
      expect.objectContaining({ scope: 'openid profile read:orders' }),
      false,
      undefined
    );
  });

  test('completeInteractiveLogin saves the transaction scope with the token', async () => {
    const stateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: {
        get: vi.fn().mockResolvedValue({ scope: 'openid profile offline_access read:orders' }),
        set: vi.fn(),
        delete: vi.fn(),
      },
      stateStore,
    });

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(stateStore.set.mock.calls[0]![1].tokenSets).toEqual([
      expect.objectContaining({ scope: '<scope>', requestedScope: 'openid profile offline_access read:orders' }),
    ]);
  });

  test('completeInteractiveLogin of a transaction saved without a scope saves the token without one', async () => {
    const stateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn().mockResolvedValue({}), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

    expect(stateStore.set.mock.calls[0]![1].tokenSets[0]).not.toHaveProperty('requestedScope');
  });
});

describe('completeInteractiveLogin - anonymousSessionLinked', () => {
  const anonymousSessionIdentifier = '__a0_anon';
  const loginOptions = { authorizationParams: { redirect_uri: `https://${domain}/callback` } };
  const callbackUrl = () => new URL(`https://${domain}?code=123`);
  const sha256Hex = (value: string) => createHash('sha256').update(value).digest('hex');

  const seedAnonymousSession = (
    store: AnonymousStore,
    sessionToken = '<anon_session_token>',
    identifier = anonymousSessionIdentifier
  ) =>
    store.set(identifier, {
      sessionToken,
      sub: 'anon@2f1c1b7e',
      createdAt: Math.floor(Date.now() / 1000),
      tokenSets: [],
      domain,
    });

  const mockTicket = () =>
    server.use(
      http.post(`https://${domain}/anonymous/token`, () =>
        HttpResponse.json({ anon_transfer_token: 'test-ticket-jwe', token_type: 'N_A', expires_in: 30 })
      )
    );

  const setup = (
    options: { anonymousStore?: AnonymousStore; enterpriseConnect?: true; anonymousSessionIdentifier?: string } = {}
  ) => {
    const transactionStore = new DefaultTransactionStore({ secret: '<secret>' });
    const transactionStoreSet = vi.spyOn(transactionStore, 'set');
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore,
      ...(options.enterpriseConnect
        ? { enterpriseConnect: true }
        : { stateStore: new DefaultStateStore({ secret: '<secret>' }) }),
      ...(options.anonymousStore && { anonymousStore: options.anonymousStore }),
      ...(options.anonymousSessionIdentifier && { anonymousSessionIdentifier: options.anonymousSessionIdentifier }),
    });
    return { serverClient, savedTransaction: () => transactionStoreSet.mock.calls[0]![1] };
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('startInteractiveLogin stores the digest of the anonymous session token, never the token', async () => {
    mockTicket();
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const { serverClient, savedTransaction } = setup({ anonymousStore });

    const url = await serverClient.startInteractiveLogin(loginOptions);

    expect(url.searchParams.get('anon_transfer_token')).toBe('test-ticket-jwe');
    expect(savedTransaction().anonymousSessionRef).toBe(sha256Hex('<anon_session_token>'));
    expect(JSON.stringify(savedTransaction())).not.toContain('<anon_session_token>');
  });

  test.each([
    ['there is no anonymous session', false, 200],
    ['minting the ticket fails', true, 500],
  ])('startInteractiveLogin stores no digest when %s', async (_, seeded, mintStatus) => {
    server.use(
      http.post(`https://${domain}/anonymous/token`, () =>
        mintStatus === 200
          ? HttpResponse.json({ anon_transfer_token: 'test-ticket-jwe', token_type: 'N_A', expires_in: 30 })
          : HttpResponse.json({ error: 'server_error', error_description: 'oops' }, { status: mintStatus })
      )
    );
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    if (seeded) {
      await seedAnonymousSession(anonymousStore);
    }
    const { serverClient, savedTransaction } = setup({ anonymousStore });

    const url = await serverClient.startInteractiveLogin(loginOptions);

    expect(url.searchParams.has('anon_transfer_token')).toBe(false);
    expect(savedTransaction()).not.toHaveProperty('anonymousSessionRef');
  });

  test('startInteractiveLogin sends no ticket when computing the digest fails, and the login goes on', async () => {
    mockTicket();
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const { serverClient, savedTransaction } = setup({ anonymousStore });
    // The digest of the session token is the first digest of the call; PKCE computes its own afterwards.
    vi.spyOn(crypto.subtle, 'digest').mockRejectedValueOnce(new Error('digest failed'));

    const url = await serverClient.startInteractiveLogin(loginOptions);

    expect(url.searchParams.has('anon_transfer_token')).toBe(false);
    expect(url.searchParams.has('code_challenge')).toBe(true);
    expect(savedTransaction()).not.toHaveProperty('anonymousSessionRef');
  });

  test('is true in the hook context and in the result when the anonymous session is the same one', async () => {
    mockTicket();
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const { serverClient } = setup({ anonymousStore });
    let anonymousSubInHook: string | undefined;
    const beforeSessionSaved = vi.fn(async (stateData: StateData) => {
      // The anonymous session is still there while the hook runs; it is cleared after the save.
      anonymousSubInHook = (await serverClient.anonymous.getSession())?.sub;
      return stateData;
    });

    await serverClient.startInteractiveLogin(loginOptions);
    const result = await serverClient.completeInteractiveLogin(callbackUrl(), undefined, undefined, {
      beforeSessionSaved,
    });

    expect(beforeSessionSaved).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ anonymousSessionLinked: true })
    );
    expect(anonymousSubInHook).toBe('anon@2f1c1b7e');
    expect(result.anonymousSessionLinked).toBe(true);
    expect(await anonymousStore.get(anonymousSessionIdentifier)).toBeUndefined();
  });

  test('reads the anonymous session under a custom anonymousSessionIdentifier', async () => {
    mockTicket();
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    // Only the custom identifier holds a session: a check that reads the default one finds nothing and reports false.
    await seedAnonymousSession(anonymousStore, '<anon_session_token>', 'custom_anon');
    const { serverClient } = setup({ anonymousStore, anonymousSessionIdentifier: 'custom_anon' });

    await serverClient.startInteractiveLogin(loginOptions);
    const result = await serverClient.completeInteractiveLogin(callbackUrl());

    expect(result.anonymousSessionLinked).toBe(true);
    expect(await anonymousStore.get('custom_anon')).toBeUndefined();
  });

  test.each([
    [
      'a different one',
      async (store: AnonymousStore) => {
        await seedAnonymousSession(store, '<other_anon_session_token>');
      },
    ],
    [
      'missing',
      async (store: AnonymousStore) => {
        await store.delete(anonymousSessionIdentifier);
      },
    ],
    [
      'unreadable',
      async (store: AnonymousStore) => {
        vi.spyOn(store, 'get').mockRejectedValue(new Error('anonymous store is down'));
      },
    ],
  ])('is false when the anonymous session at the callback is %s, and the login succeeds', async (_, change) => {
    mockTicket();
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const { serverClient } = setup({ anonymousStore });
    const beforeSessionSaved = vi.fn((stateData: StateData) => stateData);

    await serverClient.startInteractiveLogin(loginOptions);
    await change(anonymousStore);
    const result = await serverClient.completeInteractiveLogin(callbackUrl(), undefined, undefined, {
      beforeSessionSaved,
    });

    expect(beforeSessionSaved).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ anonymousSessionLinked: false })
    );
    expect(result.anonymousSessionLinked).toBe(false);
    expect(await serverClient.getUser()).toBeDefined();
  });

  test('is false when no ticket was sent at login, even if an anonymous session exists at the callback', async () => {
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    const { serverClient } = setup({ anonymousStore });

    await serverClient.startInteractiveLogin(loginOptions);
    await seedAnonymousSession(anonymousStore);
    const result = await serverClient.completeInteractiveLogin(callbackUrl());

    expect(result.anonymousSessionLinked).toBe(false);
  });

  test('is undefined when no anonymousStore is configured', async () => {
    const { serverClient } = setup();
    let hookContext: { anonymousSessionLinked?: boolean } | undefined;

    await serverClient.startInteractiveLogin(loginOptions);
    const result = await serverClient.completeInteractiveLogin(callbackUrl(), undefined, undefined, {
      beforeSessionSaved: (stateData, context) => {
        hookContext = context;
        return stateData;
      },
    });

    expect(hookContext).toBeDefined();
    expect(hookContext!.anonymousSessionLinked).toBeUndefined();
    expect(result.anonymousSessionLinked).toBeUndefined();
  });

  test('is in the result in Enterprise Connect mode', async () => {
    mockTicket();
    const anonymousStore = new DefaultAnonymousStore({ secret: '<secret>' });
    await seedAnonymousSession(anonymousStore);
    const { serverClient } = setup({ anonymousStore, enterpriseConnect: true });

    await serverClient.startInteractiveLogin(loginOptions);
    const result = await serverClient.completeInteractiveLogin(callbackUrl());

    expect(result.anonymousSessionLinked).toBe(true);
  });
});

describe('completeInteractiveLogin - beforeSessionSaved', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const authorizationDetails = [{ type: 'payment_initiation' }];

  const loginTokenResponse = (claims: Record<string, unknown> = {}) =>
    new TokenResponse(
      accessToken,
      now() + 500,
      '<id_token_new>',
      '<refresh_token_new>',
      '<scope>',
      asIdTokenClaims({ iss: `https://${domain}/`, sub: 'user_123', iat: now(), exp: now() + 500, ...claims }),
      authorizationDetails
    );

  const setup = (
    options: { existingSession?: StateData; transaction?: Record<string, unknown>; enterpriseConnect?: true } = {}
  ) => {
    const stateStore = {
      get: vi.fn().mockResolvedValue(options.existingSession),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const transactionStore = {
      get: vi.fn().mockResolvedValue({ codeVerifier: '<code_verifier>', domain, ...options.transaction }),
      set: vi.fn(),
      delete: vi.fn(),
    };
    const anonymousStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = options.enterpriseConnect
      ? new ServerClient({
          domain,
          clientId: '<client_id>',
          clientSecret: '<client_secret>',
          enterpriseConnect: true,
          transactionStore,
        })
      : new ServerClient({
          domain,
          clientId: '<client_id>',
          clientSecret: '<client_secret>',
          transactionStore,
          stateStore,
          anonymousStore,
        });
    return { serverClient, stateStore, transactionStore, anonymousStore };
  };

  const callbackUrl = () => new URL(`https://${domain}?code=123`);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('beforeSessionSaved receives the built session and the context', async () => {
    vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(loginTokenResponse({ sid: '<sid>' }));
    const { serverClient } = setup({ transaction: { appState: { returnTo: '/home' } } });
    const beforeSessionSaved = vi.fn((stateData: StateData) => stateData);

    await serverClient.completeInteractiveLogin(callbackUrl(), undefined, undefined, { beforeSessionSaved });

    expect(beforeSessionSaved).toHaveBeenCalledOnce();
    expect(beforeSessionSaved).toHaveBeenCalledWith(
      expect.objectContaining({
        idToken: '<id_token_new>',
        domain,
        user: expect.objectContaining({ sub: 'user_123' }),
        internal: expect.objectContaining({ sid: '<sid>' }),
      }),
      {
        appState: { returnTo: '/home' },
        idTokenClaims: expect.objectContaining({ sub: 'user_123', sid: '<sid>' }),
        authorizationDetails,
        // An anonymousStore is configured, and no transfer ticket was sent for this transaction.
        anonymousSessionLinked: false,
      }
    );
  });

  test('the state returned by beforeSessionSaved is saved exactly as returned', async () => {
    vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(loginTokenResponse());
    const { serverClient, stateStore, anonymousStore } = setup();
    const replaced = { custom: 'value' } as unknown as StateData;

    await serverClient.completeInteractiveLogin(callbackUrl(), undefined, undefined, {
      beforeSessionSaved: async () => replaced,
    });

    expect(stateStore.set).toHaveBeenCalledWith('__a0_session', replaced, true, undefined);
    expect(stateStore.set.mock.calls[0]![1]).toBe(replaced);
    expect(anonymousStore.delete).toHaveBeenCalled();
  });

  test('a throwing beforeSessionSaved saves nothing, keeps the anonymous session and rethrows the same error', async () => {
    vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(loginTokenResponse());
    const { serverClient, stateStore, transactionStore, anonymousStore } = setup();
    const error = new Error('rejected by app');

    await expect(
      serverClient.completeInteractiveLogin(callbackUrl(), undefined, undefined, {
        beforeSessionSaved: () => {
          throw error;
        },
      })
    ).rejects.toBe(error);

    expect(stateStore.set).not.toHaveBeenCalled();
    expect(anonymousStore.delete).not.toHaveBeenCalled();
    // The spent transaction stays deleted.
    expect(transactionStore.delete).toHaveBeenCalled();
  });

  test('beforeSessionSaved is not called in Enterprise Connect mode', async () => {
    vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(loginTokenResponse());
    const { serverClient } = setup({ enterpriseConnect: true });
    const beforeSessionSaved = vi.fn();

    await serverClient.completeInteractiveLogin(callbackUrl(), undefined, undefined, { beforeSessionSaved });

    expect(beforeSessionSaved).not.toHaveBeenCalled();
  });

  test('beforeSessionSaved is not called for a born-expired session', async () => {
    const iat = now();
    vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(
      loginTokenResponse({ iat, session_expiry: iat })
    );
    const { serverClient, stateStore } = setup();
    const beforeSessionSaved = vi.fn();

    await expect(
      serverClient.completeInteractiveLogin(callbackUrl(), undefined, undefined, { beforeSessionSaved })
    ).rejects.toBeInstanceOf(SessionExpiredError);

    expect(beforeSessionSaved).not.toHaveBeenCalled();
    expect(stateStore.set).not.toHaveBeenCalled();
  });
});

describe('beforeSessionSaved on the logins without a redirect callback', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const authorizationDetails = [{ type: 'payment_initiation' }];

  const loginTokenResponse = (claims: Record<string, unknown> = {}) =>
    new TokenResponse(
      accessToken,
      now() + 500,
      '<id_token_new>',
      '<refresh_token_new>',
      '<scope>',
      asIdTokenClaims({ iss: `https://${domain}/`, sub: 'user_123', iat: now(), exp: now() + 500, ...claims }),
      authorizationDetails
    );

  // The sub-clients of AuthClient are created per AuthClient, so spy on their prototypes.
  const probe = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

  type LoginOptions = Parameters<ServerClient['completePasswordless']>[3];

  const logins: {
    name: string;
    clearsAnonymousSession: boolean;
    mock: (response: TokenResponse) => void;
    run: (serverClient: ServerClient, loginOptions?: LoginOptions) => Promise<unknown>;
  }[] = [
    {
      name: 'completePasswordless',
      clearsAnonymousSession: true,
      mock: (response) => vi.spyOn(AuthClient.prototype, 'getTokenByPasswordlessEmail').mockResolvedValue(response),
      run: (serverClient, loginOptions) =>
        serverClient.completePasswordless(
          { connection: 'email', email: 'user@example.com', verificationCode: '123456' },
          undefined,
          undefined,
          loginOptions
        ),
    },
    {
      name: 'completePasswordlessMagicLink',
      clearsAnonymousSession: true,
      mock: (response) => vi.spyOn(AuthClient.prototype, 'getTokenByMagicLinkCode').mockResolvedValue(response),
      run: (serverClient, loginOptions) =>
        serverClient.completePasswordlessMagicLink(
          new URL(`https://${domain}/cb?code=123&state=s1`),
          undefined,
          undefined,
          loginOptions
        ),
    },
    {
      name: 'passkey.getToken',
      clearsAnonymousSession: true,
      mock: (response) =>
        vi.spyOn(Object.getPrototypeOf(probe.passkey), 'getTokenByPasskey').mockResolvedValue(response),
      run: (serverClient, loginOptions) =>
        serverClient.passkey.getToken(
          { authSession: '<auth_session>', credential: {} as never },
          undefined,
          undefined,
          loginOptions
        ),
    },
    {
      name: 'completePasswordlessDbConnection',
      clearsAnonymousSession: true,
      mock: (response) =>
        vi.spyOn(Object.getPrototypeOf(probe.passwordless), 'getTokenByPasswordlessDbConnection').mockResolvedValue(response),
      run: (serverClient, loginOptions) =>
        serverClient.completePasswordlessDbConnection(
          { authSession: '<auth_session>', otp: '123456' } as never,
          undefined,
          undefined,
          loginOptions
        ),
    },
    {
      name: 'loginBackchannel',
      clearsAnonymousSession: true,
      mock: (response) => vi.spyOn(AuthClient.prototype, 'backchannelAuthentication').mockResolvedValue(response),
      run: (serverClient, loginOptions) =>
        serverClient.loginBackchannel(
          { loginHint: { sub: 'user_123' }, bindingMessage: '<binding_message>' },
          undefined,
          undefined,
          loginOptions
        ),
    },
    {
      name: 'loginWithCustomTokenExchange',
      clearsAnonymousSession: true,
      mock: (response) => vi.spyOn(AuthClient.prototype, 'exchangeToken').mockResolvedValue(response),
      run: (serverClient, loginOptions) =>
        serverClient.loginWithCustomTokenExchange(
          { subjectToken: '<subject_token>', subjectTokenType: 'urn:acme:legacy-token' },
          undefined,
          undefined,
          loginOptions
        ),
    },
    {
      name: 'mfa.verify',
      clearsAnonymousSession: true,
      mock: (response) => vi.spyOn(Object.getPrototypeOf(probe.mfa), 'verify').mockResolvedValue(response),
      run: (serverClient, loginOptions) =>
        serverClient.mfa.verify(
          { mfaToken: '<mfa_token>', factorType: 'otp', otp: '123456' },
          undefined,
          undefined,
          loginOptions
        ),
    },
  ];

  const setup = (existingSession?: StateData) => {
    const stateStore = {
      get: vi.fn().mockResolvedValue(existingSession),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const transactionStore = {
      get: vi.fn().mockResolvedValue({ state: 's1', domain }),
      set: vi.fn(),
      delete: vi.fn(),
    };
    const anonymousStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore,
      stateStore,
      anonymousStore,
    });
    return { serverClient, stateStore, transactionStore, anonymousStore };
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe.each(logins)('$name', (login) => {
    test('receives the built session and the context', async () => {
      login.mock(loginTokenResponse({ sid: '<sid>' }));
      const { serverClient } = setup();
      const beforeSessionSaved = vi.fn((stateData: StateData) => stateData);

      await login.run(serverClient, { beforeSessionSaved });

      expect(beforeSessionSaved).toHaveBeenCalledOnce();
      expect(beforeSessionSaved).toHaveBeenCalledWith(
        expect.objectContaining({
          idToken: '<id_token_new>',
          domain,
          user: expect.objectContaining({ sub: 'user_123' }),
          internal: expect.objectContaining({ sid: '<sid>' }),
        }),
        {
          idTokenClaims: expect.objectContaining({ sub: 'user_123', sid: '<sid>' }),
          authorizationDetails,
        }
      );
    });

    test('the state it returns is saved exactly as returned', async () => {
      login.mock(loginTokenResponse());
      const { serverClient, stateStore, anonymousStore } = setup();
      const replaced = { custom: 'value' } as unknown as StateData;

      await login.run(serverClient, { beforeSessionSaved: async () => replaced });

      expect(stateStore.set).toHaveBeenCalledOnce();
      expect(stateStore.set.mock.calls[0]![1]).toBe(replaced);
      expect(anonymousStore.delete).toHaveBeenCalledTimes(login.clearsAnonymousSession ? 1 : 0);
    });

    test('when it throws, nothing is saved, the anonymous session is kept and the same error is rethrown', async () => {
      login.mock(loginTokenResponse());
      const { serverClient, stateStore, anonymousStore } = setup();
      const error = new Error('rejected by app');

      await expect(
        login.run(serverClient, {
          beforeSessionSaved: () => {
            throw error;
          },
        })
      ).rejects.toBe(error);

      expect(stateStore.set).not.toHaveBeenCalled();
      expect(anonymousStore.delete).not.toHaveBeenCalled();
    });

    test('without a hook, the built session is saved', async () => {
      login.mock(loginTokenResponse());
      const { serverClient, stateStore } = setup();

      await login.run(serverClient);

      expect(stateStore.set).toHaveBeenCalledWith(
        '__a0_session',
        expect.objectContaining({ idToken: '<id_token_new>', user: expect.objectContaining({ sub: 'user_123' }) }),
        true,
        undefined
      );
    });
  });

  test('completePasswordlessMagicLink has already deleted the spent transaction when the hook throws', async () => {
    vi.spyOn(AuthClient.prototype, 'getTokenByMagicLinkCode').mockResolvedValue(loginTokenResponse());
    const { serverClient, transactionStore } = setup();

    await expect(
      serverClient.completePasswordlessMagicLink(
        new URL(`https://${domain}/cb?code=123&state=s1`),
        undefined,
        undefined,
        {
          beforeSessionSaved: () => {
            throw new Error('rejected by app');
          },
        }
      )
    ).rejects.toThrow('rejected by app');

    // Its code is spent, so it is deleted before the session is built, as in completeInteractiveLogin.
    expect(transactionStore.delete).toHaveBeenCalledTimes(1);
  });

  test('mfa.verify does not call the hook for a born-expired session', async () => {
    const iat = now();
    vi.spyOn(Object.getPrototypeOf(probe.mfa), 'verify').mockResolvedValue(
      loginTokenResponse({ iat, session_expiry: iat })
    );
    const { serverClient, stateStore } = setup();
    const beforeSessionSaved = vi.fn();

    await expect(
      serverClient.mfa.verify({ mfaToken: '<mfa_token>', factorType: 'otp', otp: '123456' }, undefined, undefined, {
        beforeSessionSaved,
      })
    ).rejects.toThrow(SessionExpiredError);

    expect(beforeSessionSaved).not.toHaveBeenCalled();
    expect(stateStore.set).not.toHaveBeenCalled();
  });

  const storedSession = (): StateData => ({
    user: { sub: 'user_123', iss: `https://${domain}/`, custom: 'kept' },
    idToken: '<id_token_old>',
    refreshToken: '<refresh_token_old>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: now() - 100 },
  });

  test('mfa.verify with origin refresh passes previousStateData: a copy of the session as stored before', async () => {
    vi.spyOn(Object.getPrototypeOf(probe.mfa), 'verify').mockResolvedValue(loginTokenResponse({ sid: '<sid>' }));
    const stored = storedSession();
    const snapshot = structuredClone(stored);
    const { serverClient } = setup(stored);
    let seen: StateData | undefined;
    const beforeSessionSaved = vi.fn((stateData: StateData, context: { previousStateData?: StateData }) => {
      seen = structuredClone(context.previousStateData);
      // A copy: changing it changes nothing.
      context.previousStateData!.user!.custom = 'changed';
      return stateData;
    });

    await serverClient.mfa.verify(
      { mfaToken: '<mfa_token>', factorType: 'otp', otp: '123456', origin: 'refresh' },
      undefined,
      undefined,
      { beforeSessionSaved }
    );

    expect(beforeSessionSaved).toHaveBeenCalledTimes(1);
    expect(seen).toEqual(snapshot);
    expect(stored.user!.custom).toBe('kept');
  });

  test('mfa.verify with origin login passes no previousStateData', async () => {
    vi.spyOn(Object.getPrototypeOf(probe.mfa), 'verify').mockResolvedValue(loginTokenResponse({ sid: '<sid_new>' }));
    const { serverClient } = setup(storedSession());
    const beforeSessionSaved = vi.fn(
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      (stateData: StateData, _context: { previousStateData?: StateData }) => stateData
    );

    await serverClient.mfa.verify(
      { mfaToken: '<mfa_token>', factorType: 'otp', otp: '123456', origin: 'login' },
      undefined,
      undefined,
      { beforeSessionSaved }
    );

    expect(beforeSessionSaved).toHaveBeenCalledTimes(1);
    expect(beforeSessionSaved.mock.calls[0]![1]).not.toHaveProperty('previousStateData');
  });
});
describe('getAccessToken - beforeSessionSaved', () => {
  const now = () => Math.floor(Date.now() / 1000);

  const audience = 'https://api.example.com';

  const refreshResponse = (
    options: { scope?: string; tokenType?: string; idToken?: boolean; refreshToken?: string } = {}
  ) => {
    const response = new TokenResponse(
      '<access_token_refreshed>',
      now() + 3600,
      options.idToken === false ? undefined : '<id_token_refreshed>',
      options.refreshToken,
      options.scope ?? 'read:data',
      options.idToken === false
        ? undefined
        : asIdTokenClaims({ iss: `https://${domain}/`, sub: 'user_123', iat: now(), exp: now() + 3600, name: 'New' })
    );
    response.tokenType = options.tokenType ?? 'bearer';
    return response;
  };

  const session = (tokenSets: StateData['tokenSets'] = []): StateData => ({
    user: { sub: 'user_123', iss: `https://${domain}/`, name: 'Old' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets,
    domain,
    internal: { sid: '<sid>', createdAt: now() },
  });

  const cachedTokenSet = (expiresIn: number, overrides: Partial<StateData['tokenSets'][number]> = {}) => ({
    audience,
    accessToken: '<access_token_cached>',
    scope: 'read:data',
    expiresAt: now() + expiresIn,
    ...overrides,
  });

  /** A state store whose `get` returns whatever was last `set`, so consecutive calls see the update. */

  const setup = (
    options: {
      stored?: StateData;
      tokenRefreshBuffer?: number;
      authorizationParams?: { audience: string; scope: string };
    } = {}
  ) => {
    let current = options.stored;
    const stateStore = {
      get: vi.fn(async () => current),
      set: vi.fn(async (_identifier: string, stateData: StateData) => {
        current = stateData;
      }),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
      ...(options.authorizationParams && { authorizationParams: options.authorizationParams }),
      ...(options.tokenRefreshBuffer !== undefined && { tokenRefreshBuffer: options.tokenRefreshBuffer }),
    });
    return { serverClient, stateStore, saved: () => current };
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('beforeSessionSaved', () => {
    test('is not called when a cached token is served', async () => {
      const beforeSessionSaved = vi.fn();
      const { serverClient } = setup({ stored: session([cachedTokenSet(3600)]) });

      await serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, { beforeSessionSaved });

      expect(beforeSessionSaved).not.toHaveBeenCalled();
    });

    test('on a refresh, is called once with the merged state and the new claims, and its result is saved', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(
        refreshResponse({ refreshToken: '<refresh_token_rotated>' })
      );
      const { serverClient, stateStore } = setup({ stored: session([cachedTokenSet(-10)]) });
      const replaced = { custom: 'value' } as unknown as StateData;
      const beforeSessionSaved = vi.fn(async () => replaced);

      const tokenSet = await serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, {
        beforeSessionSaved,
      });

      expect(beforeSessionSaved).toHaveBeenCalledOnce();
      expect(beforeSessionSaved).toHaveBeenCalledWith(
        expect.objectContaining({
          idToken: '<id_token_refreshed>',
          refreshToken: '<refresh_token_rotated>',
          // The refresh of the token set of the login already follows the new claims; the hook can still change them.
          user: expect.objectContaining({ name: 'New' }),
          tokenSets: [expect.objectContaining({ accessToken: '<access_token_refreshed>' })],
        }),
        {
          idTokenClaims: expect.objectContaining({ sub: 'user_123', name: 'New' }),
          previousStateData: expect.objectContaining({ refreshToken: '<refresh_token>', user: expect.objectContaining({ name: 'Old' }) }),
        }
      );
      expect(stateStore.set.mock.calls[0]![1]).toBe(replaced);
      // The return value is not affected by the hook.
      expect(tokenSet.accessToken).toBe('<access_token_refreshed>');
    });

    test('can copy the new ID token claims onto user', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
      const { serverClient, saved } = setup({ stored: session([cachedTokenSet(-10)]) });

      await serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, {
        beforeSessionSaved: (stateData, { idTokenClaims }) =>
          idTokenClaims ? { ...stateData, user: idTokenClaims as StateData['user'] } : stateData,
      });

      expect(saved()!.user!.name).toBe('New');
    });

    test('passes idTokenClaims: undefined when the refresh returned no ID token', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse({ idToken: false }));
      const { serverClient } = setup({ stored: session([cachedTokenSet(-10)]) });
      const beforeSessionSaved = vi.fn((stateData: StateData) => stateData);

      await serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, { beforeSessionSaved });

      expect(beforeSessionSaved).toHaveBeenCalledWith(expect.objectContaining({ idToken: '<id_token>' }), {
        idTokenClaims: undefined,
        previousStateData: expect.anything(),
      });
    });

    test('passes previousStateData: a copy of the session as stored before the refresh', async () => {
      // No new refresh token, so the new state keeps the stored `internal` object.
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
      const stored = session([cachedTokenSet(-10)]);
      const snapshot = structuredClone(stored);
      const { serverClient } = setup({ stored });
      let previous: StateData | undefined;

      await serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, {
        beforeSessionSaved: (stateData, { previousStateData }) => {
          previous = previousStateData;
          // Changing the new state does not reach the previous one, even where the two shared objects.
          stateData.internal.createdAt = 0;
          return stateData;
        },
      });

      expect(previous).toEqual(snapshot);
      expect(previous).not.toBe(stored);
      expect(previous!.user!.name).toBe('Old');
    });

    test('a throwing hook saves nothing and rethrows the same error', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
      const { serverClient, stateStore } = setup({ stored: session([cachedTokenSet(-10)]) });
      const error = new Error('rejected by app');

      await expect(
        serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, {
          beforeSessionSaved: () => {
            throw error;
          },
        })
      ).rejects.toBe(error);

      expect(stateStore.set).not.toHaveBeenCalled();
    });

    test('is supported with fullResponse', async () => {
      const response = new Response('{}');
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue({
        data: refreshResponse(),
        response,
      } as unknown as TokenResponse);
      const { serverClient } = setup({ stored: session([cachedTokenSet(3600)]) });
      const beforeSessionSaved = vi.fn((stateData: StateData) => stateData);

      const result = await serverClient.getAccessToken(
        { audience, scope: 'read:data', fullResponse: true },
        {},
        undefined,
        { beforeSessionSaved }
      );

      expect(beforeSessionSaved).toHaveBeenCalledOnce();
      expect(result.response).toBe(response);
    });

    describe('the session changes while the hook runs', () => {
      const otherSession = (overrides: Partial<StateData>): StateData => ({
        ...session([cachedTokenSet(3600)]),
        ...overrides,
      });

      test.each([
        ['a logout', undefined],
        [
          'a login of another user',
          otherSession({
            user: { sub: 'user_456', iss: `https://${domain}/` },
            idToken: '<id_token_other_user>',
            refreshToken: '<refresh_token_other_user>',
          }),
        ],
        ['a login of the same user without a refresh token', otherSession({ idToken: '<id_token_new_login>' })],
        ['another refresh that rotated the refresh token', otherSession({ refreshToken: '<refresh_token_other_tab>' })],
      ])('%s: the state the hook returned is not saved, and the token is returned', async (_, written) => {
        vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(
          refreshResponse({ refreshToken: '<refresh_token_rotated>' })
        );
        const { serverClient, stateStore, saved } = setup({ stored: session([cachedTokenSet(-10)]) });
        const beforeSessionSaved = vi.fn(async (stateData: StateData) => {
          // Another request (another tab) writes the session while the hook runs.
          await stateStore.set('__a0_session', written as StateData);
          return stateData;
        });

        const tokenSet = await serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, {
          beforeSessionSaved,
        });

        expect(tokenSet.accessToken).toBe('<access_token_refreshed>');
        // Only the other request's write: the refresh did not save over it.
        expect(stateStore.set).toHaveBeenCalledOnce();
        expect(saved()).toBe(written);
      });

      test('an unchanged session is saved as the hook returned it', async () => {
        vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
        const { serverClient, saved } = setup({ stored: session([cachedTokenSet(-10)]) });

        await serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, {
          beforeSessionSaved: async (stateData) => ({
            ...stateData,
            user: { ...stateData.user!, department: 'support' },
          }),
        });

        expect(saved()!.user!.department).toBe('support');
      });

      test('without a hook, the session is not read again', async () => {
        vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
        const withHook = setup({ stored: session([cachedTokenSet(-10)]) });
        const withoutHook = setup({ stored: session([cachedTokenSet(-10)]) });

        await withHook.serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, {
          beforeSessionSaved: (stateData) => stateData,
        });
        await withoutHook.serverClient.getAccessToken({ audience, scope: 'read:data' });

        expect(withHook.stateStore.get.mock.calls.length).toBe(withoutHook.stateStore.get.mock.calls.length + 1);
      });
    });
  });
});

describe('logins that complete without a redirect apply the session_expiry ceiling', () => {
  const iat = Math.floor(Date.now() / 1000);
  const logins = {
    'completePasswordless (OTP)': (serverClient: ServerClient) =>
      serverClient.completePasswordless({ connection: 'email', email: 'user@example.com', verificationCode: '123456' }),
    'completePasswordlessMagicLink': (serverClient: ServerClient) =>
      serverClient.completePasswordlessMagicLink(new URL(`https://${domain}/cb?code=123&state=s1`)),
    'loginWithCustomTokenExchange': (serverClient: ServerClient) =>
      serverClient.loginWithCustomTokenExchange({ subjectToken: 'x', subjectTokenType: 'urn:acme:legacy-token' }),
  } as const;

  const setup = async (idTokenClaims: Record<string, unknown>, existing?: { sessionExpiresAt?: number }) => {
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () =>
        HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>', undefined, { iat, ...idTokenClaims }),
          expires_in: 86400,
          token_type: 'Bearer',
          scope: 'openid',
        })
      )
    );
    const stateStore = {
      get: vi.fn().mockResolvedValue(
        existing && {
          user: { sub: 'user_123', iss: `https://${domain}/` },
          idToken: 'old',
          refreshToken: 'old-rt',
          tokenSets: [],
          internal: { sid: 'old-sid', createdAt: 1 },
          ...existing,
        }
      ),
      set: vi.fn(),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const transactionStore = {
      get: vi.fn().mockResolvedValue({ state: 's1', domain }),
      set: vi.fn(),
      delete: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      stateStore,
      transactionStore,
    });
    return { serverClient, stateStore };
  };

  describe.each(Object.entries(logins))('%s', (_, login) => {
    test('throws SessionExpiredError and persists nothing when session_expiry is already past at login', async () => {
      const { serverClient, stateStore } = await setup({ session_expiry: iat });

      await expect(login(serverClient)).rejects.toBeInstanceOf(SessionExpiredError);

      expect(stateStore.set).not.toHaveBeenCalled();
    });

    test('stores the ceiling of the login', async () => {
      const { serverClient, stateStore } = await setup({ session_expiry: iat + 3600 });

      await login(serverClient);

      expect(stateStore.set.mock.calls[0]![1].sessionExpiresAt).toBe(iat + 3600);
    });

    test('a login again replaces the ceiling of the earlier login with its own', async () => {
      const { serverClient, stateStore } = await setup({ session_expiry: iat + 7200 }, { sessionExpiresAt: iat + 60 });

      await login(serverClient);

      expect(stateStore.set.mock.calls[0]![1].sessionExpiresAt).toBe(iat + 7200);
    });

    test('a login again without a ceiling clears the ceiling of the earlier login', async () => {
      const { serverClient, stateStore } = await setup({}, { sessionExpiresAt: iat + 60 });

      await login(serverClient);

      expect(stateStore.set.mock.calls[0]![1].sessionExpiresAt).toBeUndefined();
    });
  });
});

describe('completeLinkUser and completeUnlinkUser pass beforeSessionSaved to completeInteractiveLogin', () => {
  const now = () => Math.floor(Date.now() / 1000);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test.each(['completeLinkUser', 'completeUnlinkUser'] as const)('%s', async (method) => {
    vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(
      new TokenResponse(
        accessToken,
        now() + 500,
        '<id_token_new>',
        '<refresh_token_new>',
        'openid link_account offline_access',
        asIdTokenClaims({ iss: `https://${domain}/`, sub: 'user_123', iat: now(), exp: now() + 500 })
      )
    );
    const stateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn().mockResolvedValue({ codeVerifier: '<cv>', appState: { a: 1 } }), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });
    const replaced = { custom: 'value' } as unknown as StateData;
    const beforeSessionSaved = vi.fn(() => replaced);

    await serverClient[method](new URL(`https://${domain}/cb?code=123`), undefined, undefined, { beforeSessionSaved });

    expect(beforeSessionSaved).toHaveBeenCalledWith(
      expect.objectContaining({ idToken: '<id_token_new>' }),
      expect.objectContaining({ appState: { a: 1 }, idTokenClaims: expect.objectContaining({ sub: 'user_123' }) })
    );
    expect(stateStore.set.mock.calls[0]![1]).toBe(replaced);
  });
});

describe('getAccessToken - refresh and tokenRefreshBuffer with the latest login and the scope key', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const A = 'https://api-a';
  const B = 'https://api-b';

  const setup = (tokenSets: StateData['tokenSets'], clientOptions: Record<string, unknown> = {}) => {
    let current: StateData = {
      user: { sub: 'user_123' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets,
      internal: { sid: '<sid>', createdAt: now() },
    };
    const stateStore = {
      get: vi.fn(async () => current),
      set: vi.fn(async (_identifier: string, stateData: StateData) => {
        current = stateData;
      }),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
      ...clientOptions,
    });
    return { serverClient, saved: () => current };
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('refresh: true without an audience refreshes the latest login, not the audience of the client', async () => {
    const spy = vi
      .spyOn(AuthClient.prototype, 'getTokenByRefreshToken')
      .mockResolvedValue(new TokenResponse('<b_new>', now() + 3600, undefined, undefined, 'openid profile'));
    const { serverClient, saved } = setup(
      [
        { audience: B, accessToken: '<b_old>', scope: 'openid profile', expiresAt: now() + 3600 },
        { audience: A, accessToken: '<a>', scope: 'openid profile', expiresAt: now() + 3600 },
      ],
      { authorizationParams: { audience: A } }
    );

    const result = await serverClient.getAccessToken({ refresh: true });

    // Nothing is sent, so Auth0 refreshes the grant of the stored refresh token: the latest login's.
    expect(spy).toHaveBeenCalledWith({ refreshToken: '<refresh_token>' }, undefined);
    expect(result.accessToken).toBe('<b_new>');
    expect(saved().tokenSets.map((t) => `${t.audience}:${t.accessToken}`)).toEqual([`${B}:<b_new>`, `${A}:<a>`]);
  });

  test('a token inside the buffer does not win over a valid one with more scopes', async () => {
    const spy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');
    const { serverClient } = setup(
      [
        // Fewer scopes, so it would be picked first, but it expires inside the buffer.
        { audience: A, accessToken: '<almost_expired>', scope: 'openid profile', expiresAt: now() + 10 },
        { audience: A, accessToken: '<valid>', scope: 'openid profile email', expiresAt: now() + 3600 },
      ],
      { authorizationParams: { audience: A, scope: 'openid profile' }, tokenRefreshBuffer: 60 }
    );

    const result = await serverClient.getAccessToken();

    expect(result.accessToken).toBe('<valid>');
    expect(spy).not.toHaveBeenCalled();
  });

  test('without a buffer, the token with fewer scopes is still the one served', async () => {
    const { serverClient } = setup(
      [
        { audience: A, accessToken: '<fewer_scopes>', scope: 'openid profile', expiresAt: now() + 10 },
        { audience: A, accessToken: '<valid>', scope: 'openid profile email', expiresAt: now() + 3600 },
      ],
      { authorizationParams: { audience: A, scope: 'openid profile' } }
    );

    expect((await serverClient.getAccessToken()).accessToken).toBe('<fewer_scopes>');
  });

  test("getAccessTokenForConnection with the access token as subject finds the token of a client audience '' under 'default'", async () => {
    const spy = vi
      .spyOn(AuthClient.prototype, 'getTokenForConnection')
      .mockResolvedValue(new TokenResponse('<connection_token>', now() + 3600, undefined, undefined, '<scope>'));
    const { serverClient } = setup(
      [{ audience: 'default', accessToken: '<subject>', scope: 'openid', expiresAt: now() + 3600 }],
      { authorizationParams: { audience: '' } }
    );

    await serverClient.getAccessTokenForConnection({
      connection: 'google-oauth2',
      subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
    });

    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({ connection: 'google-oauth2', accessToken: '<subject>' }),
      undefined
    );
  });
});

describe('completePasswordlessDbConnection - saves the session as the other logins do', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const probe = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const run = async (existing: StateData | undefined, options: Record<string, unknown>, clientAudience?: string) => {
    const spy = vi.spyOn(Object.getPrototypeOf(probe.passwordless), 'getTokenByPasswordlessDbConnection').mockResolvedValue(
      new TokenResponse(
        '<new>',
        now() + 3600,
        '<id_token_new>',
        '<refresh_token_new>',
        'openid profile',
        asIdTokenClaims({ iss: `https://${domain}/`, sub: 'user_123', sid: '<new_sid>', iat: now(), exp: now() + 500 })
      )
    );
    const stateStore = { get: vi.fn().mockResolvedValue(existing), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      ...(clientAudience !== undefined && { authorizationParams: { audience: clientAudience } }),
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
    });
    await serverClient.completePasswordlessDbConnection({ authSession: '<auth_session>', otp: '123456', ...options } as never);
    return { saved: stateStore.set.mock.calls[0]![1] as StateData, sent: spy.mock.calls[0]![0] as Record<string, unknown> };
  };

  test('a login again puts its token set first and takes the identity of the new login', async () => {
    const { saved } = await run(
      {
        user: { sub: 'user_123', iss: `https://${domain}/`, name: 'Old' },
        idToken: '<old>',
        refreshToken: '<old_rt>',
        tokenSets: [{ audience: 'https://b', accessToken: '<b>', scope: 'openid', expiresAt: now() + 3600 }],
        internal: { sid: '<old_sid>', createdAt: 1 },
      },
      { audience: 'https://a' }
    );

    expect(saved.tokenSets.map((t) => t.accessToken)).toEqual(['<new>', '<b>']);
    expect(saved.internal.sid).toBe('<new_sid>');
    expect(saved.internal.createdAt).toBeGreaterThan(1);
  });

  test("an audience '' on the call means no audience: nothing is sent and the token is stored under default", async () => {
    const { saved, sent } = await run(undefined, { audience: '' }, 'https://client');

    expect(sent.audience).toBeUndefined();
    expect(saved.tokenSets[0]!.audience).toBe('default');
  });

  test('the scope it asked for is the key of the token when Auth0 granted less', async () => {
    const { saved } = await run(undefined, { scope: 'openid profile read:orders' });

    expect(saved.tokenSets[0]).toEqual(expect.objectContaining({ scope: 'openid profile', requestedScope: 'openid profile read:orders' }));
  });
});

describe('getAccessToken - tokenType', () => {
  const now = () => Math.floor(Date.now() / 1000);

  const audience = 'https://api.example.com';

  const refreshResponse = (
    options: { scope?: string; tokenType?: string; idToken?: boolean; refreshToken?: string } = {}
  ) => {
    const response = new TokenResponse(
      '<access_token_refreshed>',
      now() + 3600,
      options.idToken === false ? undefined : '<id_token_refreshed>',
      options.refreshToken,
      options.scope ?? 'read:data',
      options.idToken === false
        ? undefined
        : asIdTokenClaims({ iss: `https://${domain}/`, sub: 'user_123', iat: now(), exp: now() + 3600, name: 'New' })
    );
    response.tokenType = options.tokenType ?? 'bearer';
    return response;
  };

  const session = (tokenSets: StateData['tokenSets'] = []): StateData => ({
    user: { sub: 'user_123', iss: `https://${domain}/`, name: 'Old' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets,
    domain,
    internal: { sid: '<sid>', createdAt: now() },
  });

  const cachedTokenSet = (expiresIn: number, overrides: Partial<StateData['tokenSets'][number]> = {}) => ({
    audience,
    accessToken: '<access_token_cached>',
    scope: 'read:data',
    expiresAt: now() + expiresIn,
    ...overrides,
  });

  /** A state store whose `get` returns whatever was last `set`, so consecutive calls see the update. */

  const setup = (options: { stored?: StateData; tokenRefreshBuffer?: number } = {}) => {
    let current = options.stored;
    const stateStore = {
      get: vi.fn(async () => current),
      set: vi.fn(async (_identifier: string, stateData: StateData) => {
        current = stateData;
      }),
      delete: vi.fn(),
      deleteByLogoutToken: vi.fn(),
    };
    const serverClient = new ServerClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      transactionStore: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
      stateStore,
      ...(options.tokenRefreshBuffer !== undefined && { tokenRefreshBuffer: options.tokenRefreshBuffer }),
    });
    return { serverClient, stateStore, saved: () => current };
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('tokenType', () => {
    test.each(['bearer', 'dpop'])('is "%s" on the refresh result and the stored token set', async (tokenType) => {
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse({ tokenType }));
      const { serverClient, saved } = setup({ stored: session() });

      const refreshed = await serverClient.getAccessToken({ audience, scope: 'read:data' }, {});
      const cached = await serverClient.getAccessToken({ audience, scope: 'read:data' }, {});

      expect(refreshed.tokenType).toBe(tokenType);
      expect(cached.tokenType).toBe(tokenType);
      expect(saved()!.tokenSets[0]!.tokenType).toBe(tokenType);
    });

    test('a stored token set without the field returns undefined from the cache, and is set after a refresh', async () => {
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
      const { serverClient } = setup({ stored: session([cachedTokenSet(3600)]) });

      expect((await serverClient.getAccessToken({ audience, scope: 'read:data' }, {})).tokenType).toBeUndefined();

      const expired = setup({ stored: session([cachedTokenSet(-10)]) });
      expect((await expired.serverClient.getAccessToken({ audience, scope: 'read:data' }, {})).tokenType).toBe('bearer');
    });

    test('is stored at login, lowercased from the token endpoint response', async () => {
      const stateStore = new DefaultStateStore({ secret: '<secret>' });
      const serverClient = new ServerClient({
        domain,
        clientId: '<client_id>',
        clientSecret: '<client_secret>',
        transactionStore: {
          get: vi.fn().mockResolvedValue({ codeVerifier: '<code_verifier>', domain }),
          set: vi.fn(),
          delete: vi.fn(),
        },
        stateStore,
      });

      // The mock token endpoint answers with `token_type: 'Bearer'`.
      await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));

      const stateData = await stateStore.get('__a0_session');
      expect(stateData!.tokenSets[0]!.tokenType).toBe('bearer');
    });
  });
});
