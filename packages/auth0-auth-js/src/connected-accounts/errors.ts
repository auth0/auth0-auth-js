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
   * Set when the request failed before an API response: the OAuth error code of the failure, for example
   * `use_dpop_nonce`.
   */
  error?: string;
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

  constructor(code: string, message: string, cause?: ConnectedAccountsApiErrorResponse) {
    super(message);

    this.code = code;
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
  constructor(message: string, cause?: ConnectedAccountsApiErrorResponse) {
    super('connected_accounts_connect_error', message, cause);
    this.name = 'ConnectedAccountsConnectError';
  }
}

/**
 * Error thrown when completing the connection of an account fails.
 *
 * @category Errors
 */
export class ConnectedAccountsCompleteError extends ConnectedAccountsError {
  constructor(message: string, cause?: ConnectedAccountsApiErrorResponse) {
    super('connected_accounts_complete_error', message, cause);
    this.name = 'ConnectedAccountsCompleteError';
  }
}

/**
 * Error thrown when deleting a connected account fails.
 *
 * @category Errors
 */
export class ConnectedAccountsDeleteError extends ConnectedAccountsError {
  constructor(message: string, cause?: ConnectedAccountsApiErrorResponse) {
    super('connected_accounts_delete_error', message, cause);
    this.name = 'ConnectedAccountsDeleteError';
  }
}
