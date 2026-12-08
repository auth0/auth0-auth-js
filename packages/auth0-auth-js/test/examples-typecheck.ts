/**
 * Compile-time type-checking fixture for the fullResponse feature.
 * This file is NOT executed by vitest — it is checked via `npm run type-check:examples`
 * (tsconfig.examples.json) in the CI pipeline.
 * Ensures overload discrimination and type exports function correctly.
 *
 * Test coverage:
 *  - T-RG-01 (RG-1 gate): fullResponse overloads compile without error
 *  - T-AUTH-GRANTREQFN-EXPORT: GrantRequestFn re-export from passwordless
 */

import type { AuthClient } from '../src/auth-client.js';
import type { ApiResponse, TokenResponse } from '../src/types.js';
import type { GrantRequestFn } from '../src/passwordless/types.js';
import type { SignUpResult } from '../src/database/types.js';
import type { PasskeyCredentialResponse } from '../src/passkey/types.js';
import { EMBEDDED_CAPABILITIES, EmbeddedAuthorizeError } from '../src/embedded/index.js';
import type {
  EmbeddedCapability,
  EmbeddedReason,
  EmbeddedStartStep,
  EmbeddedStep,
  NextAction,
} from '../src/embedded/index.js';

// Dummy client instance (type-level only)
declare const client: AuthClient;

// ----------------------------------------------------------------------------
// T-RG-01: fullResponse overload signatures compile
// ----------------------------------------------------------------------------

async function typeCheckFullResponseOverloads() {
  // getTokenByRefreshToken: no flag → TokenResponse
  const r1: TokenResponse = await client.getTokenByRefreshToken({ refreshToken: 'rt' });

  // getTokenByRefreshToken: fullResponse: true → ApiResponse<TokenResponse>
  const r2: ApiResponse<TokenResponse> = await client.getTokenByRefreshToken({
    refreshToken: 'rt',
    fullResponse: true,
  });

  // getTokenByCode: fullResponse: true
  const r3: ApiResponse<TokenResponse> = await client.getTokenByCode(new URL('https://auth0.local?code=c&state=s'), {
    codeVerifier: 'v',
    fullResponse: true,
  });

  // getTokenByMagicLinkCode: fullResponse: true
  const r4: ApiResponse<TokenResponse> = await client.getTokenByMagicLinkCode(
    new URL('https://auth0.local?code=c&state=s'),
    { expectedState: 's', fullResponse: true }
  );

  // getTokenByPassword: fullResponse: true
  const r5: ApiResponse<TokenResponse> = await client.getTokenByPassword({
    username: 'user',
    password: 'pass',
    fullResponse: true,
  });

  // getTokenByPasswordlessEmail: fullResponse: true
  const r6: ApiResponse<TokenResponse> = await client.getTokenByPasswordlessEmail({
    email: 'e@e.com',
    code: '123456',
    fullResponse: true,
  });

  // getTokenByPasswordlessSms: fullResponse: true
  const r7: ApiResponse<TokenResponse> = await client.getTokenByPasswordlessSms({
    phoneNumber: '+15555555',
    code: '123456',
    fullResponse: true,
  });

  // exchangeToken (profile): fullResponse: true
  const r8: ApiResponse<TokenResponse> = await client.exchangeToken({
    subjectToken: 'st',
    subjectTokenType: 'urn:t',
    fullResponse: true,
  });

  // exchangeToken (vault): fullResponse: true
  const r9: ApiResponse<TokenResponse> = await client.exchangeToken({
    connection: 'conn',
    subjectToken: 'st',
    subjectTokenType: 'urn:ietf:params:oauth:token-type:refresh_token',
    fullResponse: true,
  });

  // getTokenForConnection: fullResponse: true
  const r10: ApiResponse<TokenResponse> = await client.getTokenForConnection({
    connection: 'conn',
    refreshToken: 'rt',
    fullResponse: true,
  });

  // backchannelAuthentication: fullResponse: true
  const r11: ApiResponse<TokenResponse> = await client.backchannelAuthentication({
    bindingMessage: 'Confirm login on your phone',
    loginHint: { sub: 's' },
    fullResponse: true,
  });

  // getTokenByClientCredentials: fullResponse: true
  const r12: ApiResponse<TokenResponse> = await client.getTokenByClientCredentials({
    audience: 'https://api.example.com',
    fullResponse: true,
  });

  // mfa.verify: fullResponse: true
  const r13: ApiResponse<TokenResponse> = await client.mfa.verify({
    mfaToken: 'mt',
    factorType: 'otp',
    otp: '123456',
    fullResponse: true,
  });

  // passkey.getTokenByPasskey: fullResponse: true
  const r14: ApiResponse<TokenResponse> = await client.passkey.getTokenByPasskey({
    authSession: 'as',
    credential: {} as PasskeyCredentialResponse,
    fullResponse: true,
  });

  // passwordless.getTokenByPasswordlessDbConnection: fullResponse: true
  const r15: ApiResponse<TokenResponse> = await client.passwordless.getTokenByPasswordlessDbConnection({
    authSession: 'opaque-session-token',
    otp: '123456',
    fullResponse: true,
  });

  // --- Non-token methods (Gap A) ---

  // database.signUp: no flag → SignUpResult; fullResponse → ApiResponse<SignUpResult>
  const r16: SignUpResult = await client.database.signUp({ email: 'e@e.com', password: 'pw', connection: 'db' });
  const r17: ApiResponse<SignUpResult> = await client.database.signUp({
    email: 'e@e.com',
    password: 'pw',
    connection: 'db',
    fullResponse: true,
  });

  // database.changePassword: no flag → string; fullResponse → ApiResponse<string>
  const r18: string = await client.database.changePassword({ email: 'e@e.com', connection: 'db' });
  const r19: ApiResponse<string> = await client.database.changePassword({
    email: 'e@e.com',
    connection: 'db',
    fullResponse: true,
  });

  // passwordless.sendEmail: no flag → void; fullResponse → ApiResponse<void>
  const r20: void = await client.passwordless.sendEmail({ email: 'e@e.com' });
  const r21: ApiResponse<void> = await client.passwordless.sendEmail({ email: 'e@e.com', fullResponse: true });

  // passwordless.sendSms: no flag → void; fullResponse → ApiResponse<void>
  const r22: void = await client.passwordless.sendSms({ phoneNumber: '+15555555' });
  const r23: ApiResponse<void> = await client.passwordless.sendSms({ phoneNumber: '+15555555', fullResponse: true });

  // Suppress unused variable warnings
  void [r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r15, r16, r17, r18, r19, r20, r21, r22, r23];
}

// ----------------------------------------------------------------------------
// T-NEG-04: backchannelAuthenticationGrant has no fullResponse overload
// ----------------------------------------------------------------------------

async function typeCheckBackchannelAuthenticationGrantNoFullResponse() {
  // @ts-expect-error — fullResponse is not in backchannelAuthenticationGrant's options type
  await client.backchannelAuthenticationGrant({ authReqId: 'id', fullResponse: true });
}

// ----------------------------------------------------------------------------
// T-EMBEDDED: Embedded Authorize public types
// ----------------------------------------------------------------------------

async function typeCheckEmbedded() {
  // authorize() accepts the frozen default list and returns a start step with the verifier
  const start: EmbeddedStartStep = await client.embedded.authorize({
    connection: 'db',
    capabilities: EMBEDDED_CAPABILITIES,
  });
  const verifier: string = start.codeVerifier;

  // confirmSignup: custom fields are string values
  await client.embedded.confirmSignup({ authSession: start.authSession, customFields: { plan: 'pro' } });
  // confirmSignup: a passkey is the JSON of the credential the browser created
  const created: PasskeyCredentialResponse = {
    id: 'c',
    rawId: 'c',
    type: 'public-key',
    response: { clientDataJSON: 'cd', attestationObject: 'ao' },
  };
  await client.embedded.confirmSignup({ authSession: start.authSession, passkey: created });

  // A step is `next` or `code`, narrowed by `status`
  const step: EmbeddedStep = await client.embedded.verifyOtp({ authSession: start.authSession, otp: '123456' });
  const passkeyStep: EmbeddedStep = await client.embedded.verifyPasskey({
    authSession: start.authSession,
    credential: { id: 'id', rawId: 'id', type: 'public-key', response: { clientDataJSON: 'c', authenticatorData: 'a', signature: 's', userHandle: 'u' } },
  });
  void passkeyStep;
  if (step.status === 'code') {
    // getTokenByCode: no flag -> TokenResponse; fullResponse -> ApiResponse<TokenResponse>
    const tokens: TokenResponse = await client.embedded.getTokenByCode({ code: step.code, codeVerifier: verifier });
    const full: ApiResponse<TokenResponse> = await client.embedded.getTokenByCode({
      code: step.code,
      codeVerifier: verifier,
      fullResponse: true,
    });
    void [tokens, full];
  } else {
    const reason: EmbeddedReason | undefined = step.reason;
    const actionMessage: string | undefined = step.customErrorMessage;
    void [reason, actionMessage, step.customErrorCode];
    for (const item of step.next) {
      renderItem(item);
    }
  }
}

// `NextAction` narrows by `action`. The `never` check fails to compile when a new member is added
// without a case, which is what a consumer's exhaustive switch relies on.
function renderItem(item: NextAction): string {
  switch (item.action) {
    case 'action:identify:email:v1':
    case 'action:identify:phone:v1':
    case 'action:identify:username:v1':
    case 'action:verify:password:v1':
    case 'action:verify:recovery-code:v1':
    case 'action:enroll:totp:v1':
    case 'action:enroll:recovery-code:v1':
      return item.action;
    case 'action:challenge:email:v1':
      return `${item.index} ${item.identifier}`;
    case 'action:challenge:phone:v1':
      return `${item.index} ${item.identifier} ${item.deliveryMethods.join(',')}`;
    case 'action:challenge:push:v1':
      return `${item.index} ${item.name}`;
    case 'action:verify:otp:v1':
      return `${item.channel} ${item.identifier ?? ''}`;
    case 'action:verify:passkey:v1':
      return `${item.authnParamsPublicKey.rpId} ${item.authnParamsPublicKey.challenge}`;
    case 'action:verify:oob:v1':
      return `${item.pollInMs} ${item.uri ?? ''}`;
    case 'action:confirm:recovery-code:v1':
      return item.newCode;
    case 'action:confirm:totp:v1':
      return item.uri;
    case 'action:enroll:phone:v1':
      return item.deliveryMethods.join(',');
    case 'action:enroll:push:v1':
      return `${item.appName ?? ''} ${item.appleAppLink ?? ''} ${item.googleAppLink ?? ''}`;
    case 'action:signup:v1':
      return item.identifiers.map((i) => `${i.type}:${i.required}`).join(',');
    case 'action:signup:confirm:v1':
      return `${item.passwordComplexity?.minLength} ${item.authnParamsPublicKey?.rp.id ?? ''}`;
    case 'unknown':
      return item.rawAction;
    default: {
      const exhaustive: never = item;
      return exhaustive;
    }
  }
}

// Every capability is a valid `action` of the same wire name
const _capability: EmbeddedCapability = 'action:verify:otp:v1';
const _error = new EmbeddedAuthorizeError('m', { error: 'e', isRetryable: false });

// ----------------------------------------------------------------------------
// T-AUTH-GRANTREQFN-EXPORT: GrantRequestFn is exported from passwordless
// ----------------------------------------------------------------------------

const _grantRequestFnCheck: GrantRequestFn = null!;

// Suppress unused warnings
void typeCheckFullResponseOverloads;
void typeCheckBackchannelAuthenticationGrantNoFullResponse;
void _grantRequestFnCheck;
void typeCheckEmbedded;
void _capability;
void _error;
