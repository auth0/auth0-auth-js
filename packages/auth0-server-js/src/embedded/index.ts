export { ServerEmbeddedClient, EMBEDDED_DEFAULT_CAPABILITIES } from './server-embedded-client.js';
export type {
  EmbeddedAuthorizeOptions,
  EmbeddedIdentifyInput,
  EmbeddedVerifyOtpInput,
  EmbeddedVerifyPasskeyInput,
  EmbeddedVerifyPasswordInput,
  EmbeddedVerifyRecoveryCodeInput,
  EmbeddedChallengeInput,
  EmbeddedChallengePhoneInput,
  EmbeddedConfirmSignupInput,
  EmbeddedConfirmTotpInput,
  EmbeddedEnrollPhoneInput,
  EmbeddedNext,
  EmbeddedAuthenticated,
  EmbeddedResult,
} from './types.js';

// Re-export what an application needs to handle the results and errors of `embedded.*`, so it can narrow
// them without importing auth0-auth-js directly. `EmbeddedAuthorizeError` is thrown when Auth0 rejects a step
// or cannot be reached, and `TokenByCodeError` when the final token exchange fails.
export { EmbeddedAuthorizeError, TokenByCodeError } from '@auth0/auth0-auth-js';
export type {
  EmbeddedCapability,
  EmbeddedDeliveryMethod,
  EmbeddedIdentifierType,
  EmbeddedReason,
  NextAction,
} from '@auth0/auth0-auth-js';
