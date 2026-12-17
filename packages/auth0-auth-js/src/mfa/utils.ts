import type {
  AuthenticatorResponse,
  AuthenticatorApiResponse,
  EnrollmentResponse,
  EnrollmentApiResponse,
  ChallengeResponse,
  ChallengeApiResponse,
  OobChannel,
} from './types.js';

/**
 * Resolves the single delivery channel of a listed authenticator.
 * Uses `oob_channel` when present, otherwise the first of `oob_channels`
 * (accepted as an array or a plain string, since both shapes are documented/observed).
 * @internal
 */
function resolveOobChannel(api: AuthenticatorApiResponse): OobChannel | undefined {
  if (api.oob_channel !== undefined) {
    return api.oob_channel;
  }

  const channels: OobChannel[] | OobChannel | undefined = api.oob_channels;
  return Array.isArray(channels) ? channels[0] : channels;
}

/**
 * Transforms API authenticator response (snake_case) to SDK format (camelCase).
 * @internal
 */
export function transformAuthenticatorResponse(api: AuthenticatorApiResponse): AuthenticatorResponse {
  return {
    id: api.id,
    authenticatorType: api.authenticator_type,
    active: api.active,
    name: api.name,
    oobChannels: api.oob_channels,
    oobChannel: resolveOobChannel(api),
    type: api.type,
    // Added only when present, so the shape for a response without them is unchanged.
    ...(api.phone_number !== undefined && { phoneNumber: api.phone_number }),
    ...(api.created_at !== undefined && { createdAt: api.created_at }),
    ...(api.last_auth !== undefined && { lastAuthenticatedAt: api.last_auth }),
  };
}

/**
 * Transforms API enrollment response (snake_case) to SDK format (camelCase).
 * @internal
 */
export function transformEnrollmentResponse(api: EnrollmentApiResponse): EnrollmentResponse {
  if (api.authenticator_type === 'otp') {
    return {
      authenticatorType: 'otp',
      secret: api.secret,
      barcodeUri: api.barcode_uri,
      recoveryCodes: api.recovery_codes,
      id: api.id,
    };
  }
  
  // OOB - covers SMS, Voice, Auth0, and Email channels
  if (api.authenticator_type === 'oob') {
    return {
      authenticatorType: 'oob',
      oobChannel: api.oob_channel,
      oobCode: api.oob_code,
      bindingMethod: api.binding_method,
      id: api.id,
      barcodeUri: api.barcode_uri,
      recoveryCodes: api.recovery_codes,
    };
  }

  throw new Error(`Unexpected authenticator type: ${(api as { authenticator_type: string }).authenticator_type}`);
}

/**
 * Transforms API challenge response (snake_case) to SDK format (camelCase).
 * Only includes optional fields when they have values.
 * @internal
 */
export function transformChallengeResponse(api: ChallengeApiResponse): ChallengeResponse {
  const result: ChallengeResponse = {
    challengeType: api.challenge_type,
  };

  if (api.oob_code !== undefined) {
    result.oobCode = api.oob_code;
  }

  if (api.binding_method !== undefined) {
    result.bindingMethod = api.binding_method;
  }

  return result;
}
