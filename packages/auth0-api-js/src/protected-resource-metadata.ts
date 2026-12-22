/**
 * RFC 9728 - OAuth 2.0 Protected Resource Metadata
 * https://datatracker.ietf.org/doc/html/rfc9728
 */

import { MissingRequiredArgumentError } from "./errors.js";

/**
 * Supported methods of sending an OAuth 2.0 bearer token
 * @category Protected Resource
 */
export enum BearerMethod {
  HEADER = "header",
  BODY = "body",
  QUERY = "query",
}

/**
 * Supported signing algorithms
 * @category Protected Resource
 */
export enum SigningAlgorithm {
  RS256 = "RS256",
  RS384 = "RS384",
  RS512 = "RS512",
  ES256 = "ES256",
  ES384 = "ES384",
  ES512 = "ES512",
  PS256 = "PS256",
  PS384 = "PS384",
  PS512 = "PS512",
  ML_DSA_44 = "ML-DSA-44",
  ML_DSA_65 = "ML-DSA-65",
  ML_DSA_87 = "ML-DSA-87",
  HS256 = "HS256",
  HS384 = "HS384",
  HS512 = "HS512",
}

/**
 * Grant types supported
 * @category Protected Resource
 */
export enum GrantType {
  AUTHORIZATION_CODE = "authorization_code",
  IMPLICIT = "implicit",
  PASSWORD = "password",
  CLIENT_CREDENTIALS = "client_credentials",
  REFRESH_TOKEN = "refresh_token",
  JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer",
  SAML2_BEARER = "urn:ietf:params:oauth:grant-type:saml2-bearer",
  DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code",
}

/**
 * Interface for Protected Resource Metadata
 * @category Protected Resource
 */
export interface IProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  jwks_uri?: string;
  scopes_supported?: string[];
  bearer_methods_supported?: BearerMethod[];
  resource_signing_alg_values_supported?: SigningAlgorithm[];
  resource_name?: string;
  resource_documentation?: string;
  resource_policy_uri?: string;
  resource_tos_uri?: string;
  tls_client_certificate_bound_access_tokens?: boolean;
  authorization_details_types_supported?: string[];
  dpop_signing_alg_values_supported?: string[];
  dpop_bound_access_tokens_required?: boolean;
}

/**
 * Builder for creating a ProtectedResourceMetadata instance
 * @category Protected Resource
 *
 * @example
 * ```typescript
 * const metadata = new ProtectedResourceMetadataBuilder('https://api.example.com', ['https://auth.example.com'])
 *   .withJwksUri('https://api.example.com/.well-known/jwks.json')
 *   .withScopesSupported(['read', 'write'])
 *   .build();
 * // serialize to json
 * const json = metadata.toJSON();
 * ```
 */
export class ProtectedResourceMetadataBuilder {
  private readonly props: Partial<IProtectedResourceMetadata> &
    Pick<IProtectedResourceMetadata, "resource" | "authorization_servers">;

  /**
   * Constructor for the builder
   * @param resource - The protected resource identifier (REQUIRED)
   * @param authorization_servers - Array of authorization server URLs (REQUIRED)
   * @category Constructor
   */
  constructor(resource: string, authorization_servers: string[]) {
    if (!resource?.trim()) {
      throw new MissingRequiredArgumentError("resource");
    }
    if (
      !Array.isArray(authorization_servers) ||
      authorization_servers.length === 0
    ) {
      throw new MissingRequiredArgumentError("authorization_servers");
    }
    this.props = { resource, authorization_servers };
  }

  get properties(): IProtectedResourceMetadata {
    return this.props;
  }

  /**
   * Builds the ProtectedResourceMetadata
   * @category Actions
   */
  public build() {
    return new ProtectedResourceMetadata(this);
  }

  /**
   * Builder method to add JWKS URI
   * @category Builder
   */
  withJwksUri(jwks_uri: string): this {
    this.props.jwks_uri = jwks_uri;
    return this;
  }

  /**
   * Builder method to add supported scopes
   * @category Builder
   */
  withScopesSupported(scopes_supported: string[]): this {
    this.props.scopes_supported = [...scopes_supported];
    return this;
  }

  /**
   * Builder method to add supported bearer methods
   * @category Builder
   */
  withBearerMethodsSupported(
    bearer_methods_supported: BearerMethod[]
  ): this {
    this.props.bearer_methods_supported = [...bearer_methods_supported];
    return this;
  }

  /**
   * Builder method to add supported resource signing algorithms
   * @category Builder
   */
  withResourceSigningAlgValuesSupported(
    resource_signing_alg_values_supported: SigningAlgorithm[]
  ): this {
    this.props.resource_signing_alg_values_supported = [...resource_signing_alg_values_supported];
    return this;
  }

  /**
   * Builder method to add resource_name
   * @category Builder
   */
  withResourceName(resource_name: string): this {
    this.props.resource_name = resource_name;
    return this;
  }

  /**
   * Builder method to add resource documentation URL
   * @category Builder
   */
  withResourceDocumentation(resource_documentation: string): this {
    this.props.resource_documentation = resource_documentation;
    return this;
  }

  /**
   * Builder method to add resource policy URI
   * @category Builder
   */
  withResourcePolicyUri(resource_policy_uri: string): this {
    this.props.resource_policy_uri = resource_policy_uri;
    return this;
  }

  /**
   * Builder method to add resource terms of service URI
   * @category Builder
   */
  withResourceTosUri(resource_tos_uri: string): this {
    this.props.resource_tos_uri = resource_tos_uri;
    return this;
  }

  /**
   * Builder method to enable TLS client certificate bound access tokens
   * @category Builder
   */
  withTlsClientCertificateBoundAccessTokens(tls_client_certificate_bound_access_tokens: boolean): this {
    this.props.tls_client_certificate_bound_access_tokens = tls_client_certificate_bound_access_tokens;
    return this;
  }

  /**
   * Builder method to add supported authorization details types
   * @category Builder
   */
  withAuthorizationDetailsTypesSupported(authorization_details_types_supported: string[]): this {
    this.props.authorization_details_types_supported = [...authorization_details_types_supported];
    return this;
  }

  /**
   * Builder method to add supported DPoP signing algorithms
   * @category Builder
   */
  withDpopSigningAlgValuesSupported(dpop_signing_alg_values_supported: string[]): this {
    this.props.dpop_signing_alg_values_supported = [...dpop_signing_alg_values_supported];
    return this;
  }

  /**
   * Builder method to require DPoP bound access tokens
   * @category Builder
   */
  withDpopBoundAccessTokensRequired(dpop_bound_access_tokens_required: boolean): this {
    this.props.dpop_bound_access_tokens_required = dpop_bound_access_tokens_required;
    return this;
  }


}

/**
 * @category Protected Resource
 */
export class ProtectedResourceMetadata {
  readonly #resource: string;
  readonly #authorization_servers: string[];
  readonly #jwks_uri?: string;
  readonly #scopes_supported?: string[];
  readonly #bearer_methods_supported?: BearerMethod[];
  readonly #resource_signing_alg_values_supported?: SigningAlgorithm[];
  readonly #resource_documentation?: string;
  readonly #resource_policy_uri?: string;
  readonly #resource_tos_uri?: string;
  readonly #resource_name?: string;
  readonly #tls_client_certificate_bound_access_tokens?: boolean;
  readonly #authorization_details_types_supported?: string[];
  readonly #dpop_signing_alg_values_supported?: string[];
  readonly #dpop_bound_access_tokens_required?: boolean;

  constructor(builder: ProtectedResourceMetadataBuilder) {
    const props = builder.properties;
    this.#resource = props.resource;
    this.#authorization_servers = [...props.authorization_servers];
    this.#jwks_uri = props.jwks_uri;
    this.#scopes_supported = props.scopes_supported
      ? [...props.scopes_supported]
      : undefined;
    this.#bearer_methods_supported = props.bearer_methods_supported
      ? [...props.bearer_methods_supported]
      : undefined;
    this.#resource_signing_alg_values_supported = props.resource_signing_alg_values_supported
      ? [...props.resource_signing_alg_values_supported]
      : undefined;
    this.#resource_documentation = props.resource_documentation;
    this.#resource_policy_uri = props.resource_policy_uri;
    this.#resource_tos_uri = props.resource_tos_uri;
    this.#resource_name = props.resource_name;
    this.#tls_client_certificate_bound_access_tokens = props.tls_client_certificate_bound_access_tokens;
    this.#authorization_details_types_supported = props.authorization_details_types_supported
      ? [...props.authorization_details_types_supported]
      : undefined;
    this.#dpop_signing_alg_values_supported = props.dpop_signing_alg_values_supported
      ? [...props.dpop_signing_alg_values_supported]
      : undefined;
    this.#dpop_bound_access_tokens_required = props.dpop_bound_access_tokens_required;
  }

  /**
   * Convert to JSON representation
   */
  public toJSON(): IProtectedResourceMetadata {
    return {
      resource: this.#resource,
      authorization_servers: [...this.#authorization_servers],

      ...(this.#jwks_uri !== undefined && { jwks_uri: this.#jwks_uri }),
      ...(this.#scopes_supported !== undefined && {
        scopes_supported: [...this.#scopes_supported],
      }),
      ...(this.#bearer_methods_supported !== undefined && {
        bearer_methods_supported: [...this.#bearer_methods_supported],
      }),
      ...(this.#resource_signing_alg_values_supported !== undefined && {
        resource_signing_alg_values_supported: [...this.#resource_signing_alg_values_supported],
      }),
      ...(this.#resource_documentation !== undefined && {
        resource_documentation: this.#resource_documentation,
      }),
      ...(this.#resource_policy_uri !== undefined && {
        resource_policy_uri: this.#resource_policy_uri,
      }),
      ...(this.#resource_tos_uri !== undefined && {
        resource_tos_uri: this.#resource_tos_uri,
      }),
      ...(this.#resource_name !== undefined && {
        resource_name: this.#resource_name,
      }),
      ...(this.#tls_client_certificate_bound_access_tokens !== undefined && {
        tls_client_certificate_bound_access_tokens: this.#tls_client_certificate_bound_access_tokens,
      }),
      ...(this.#authorization_details_types_supported !== undefined && {
        authorization_details_types_supported: [...this.#authorization_details_types_supported],
      }),
      ...(this.#dpop_signing_alg_values_supported !== undefined && {
        dpop_signing_alg_values_supported: [...this.#dpop_signing_alg_values_supported],
      }),
      ...(this.#dpop_bound_access_tokens_required !== undefined && {
        dpop_bound_access_tokens_required: this.#dpop_bound_access_tokens_required,
      }),
    };
  }
}
