import { extractHttpMetadata } from '../errors.js';

/**
 * The problem details of a My Account API error response (RFC 9457), plus the HTTP metadata of the response.
 *
 * @category Errors
 */
export interface ConnectedAccountsApiErrorResponse {
  type?: string;
  title?: string;
  detail?: string;
  status?: number;
  validation_errors?: Array<{ detail: string; field?: string; pointer?: string; source?: string }>;
  /**
   * The error of the failure. For a response with a `WWW-Authenticate` challenge, the `error` of the challenge, for
   * example `invalid_token`, `insufficient_scope` or `use_dpop_nonce`. For a request that could not be made or did not
   * get a response, the name of the error that was thrown, for example `ClientError` (an aborted request) or
   * `TypeError` (a network failure).
   */
  error?: string;
  /**
   * The description of the failure: the `error_description` of the challenge, or the message of the error that was
   * thrown.
   */
  error_description?: string;
  /**
   * HTTP status code from the error response, when available.
   */
  statusCode?: number;
  /**
   * Response headers from the error response, when available. Sensitive headers are removed.
   */
  headers?: Headers;
  /**
   * Raw response body text, when available.
   */
  body?: string;
}

/**
 * Base class for Connected Accounts errors (extends `Error`, not `ApiError`).
 * Surfaces HTTP metadata (`statusCode`, `headers`, `body`) from the error response.
 */
abstract class ConnectedAccountsError extends Error {
  public cause?: ConnectedAccountsApiErrorResponse;
  public code: string;
  /**
   * HTTP status code from the error response, when available.
   */
  public statusCode?: number;
  /**
   * Response headers from the error response, when available. Sensitive headers are removed.
   */
  public headers?: Headers;
  /**
   * Raw response body text, when available.
   */
  public body?: string;
  /**
   * The error that was thrown when the request could not be made or did not get a response (an aborted request, a
   * timeout, a network failure, an access token that is not usable). Not set for an error response of Auth0.
   */
  public originalError?: unknown;

  constructor(code: string, message: string, cause?: ConnectedAccountsApiErrorResponse, originalError?: unknown) {
    super(message);

    this.code = code;
    this.originalError = originalError;
    this.cause = cause && {
      type: cause.type,
      title: cause.title,
      detail: cause.detail,
      status: cause.status,
      validation_errors: cause.validation_errors,
      error: cause.error,
      error_description: cause.error_description,
    };

    const meta = extractHttpMetadata(cause);
    this.statusCode = meta.statusCode;
    this.headers = meta.headers;
    this.body = meta.body;
  }
}

/**
 * Error thrown when starting to connect an account fails.
 *
 * @category Errors
 */
export class ConnectedAccountsConnectError extends ConnectedAccountsError {
  constructor(message: string, cause?: ConnectedAccountsApiErrorResponse, originalError?: unknown) {
    super('connected_accounts_connect_error', message, cause, originalError);
    this.name = 'ConnectedAccountsConnectError';
  }
}

/**
 * Error thrown when completing the connection of an account fails.
 *
 * @category Errors
 */
export class ConnectedAccountsCompleteError extends ConnectedAccountsError {
  constructor(message: string, cause?: ConnectedAccountsApiErrorResponse, originalError?: unknown) {
    super('connected_accounts_complete_error', message, cause, originalError);
    this.name = 'ConnectedAccountsCompleteError';
  }
}

/**
 * Error thrown when deleting a connected account fails.
 *
 * @category Errors
 */
export class ConnectedAccountsDeleteError extends ConnectedAccountsError {
  constructor(message: string, cause?: ConnectedAccountsApiErrorResponse, originalError?: unknown) {
    super('connected_accounts_delete_error', message, cause, originalError);
    this.name = 'ConnectedAccountsDeleteError';
  }
}

/**
 * Error thrown when listing the connected accounts fails.
 *
 * @category Errors
 */
export class ConnectedAccountsListError extends ConnectedAccountsError {
  constructor(message: string, cause?: ConnectedAccountsApiErrorResponse, originalError?: unknown) {
    super('connected_accounts_list_error', message, cause, originalError);
    this.name = 'ConnectedAccountsListError';
  }
}
