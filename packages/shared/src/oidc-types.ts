/** OpenID Connect Relying Party client and authorization consent contracts. */

import type { AliasStatus } from './identity-types';

/** Norma memory space permissions aligned with RFC §4.2 SpacePermission. */
export type NormaSpacePermission = 'read' | 'write' | 'transition' | 'admin';

/**
 * Optional scoped ecosystem claims projected into ES256 id_token & /oauth/userinfo
 * strictly when the corresponding scope (`norma` / `cardo`) is explicitly authorized.
 */
export interface OidcFederatedClaimsDTO {
  normaSpaces?: string[];
  normaPerms?: NormaSpacePermission[];
  cardoRoles?: string[];
}

export interface OidcClientDTO {
  clientId: string;
  name: string;
  confidential: boolean;
  redirectUris: string[];
  allowedScopes: string[];
  identityId: string | null;
  federatedClaims?: OidcFederatedClaimsDTO;
  createdAt: string;
  updatedAt: string;
}

export interface OidcClientCreatedDTO extends OidcClientDTO {
  /** Shown once upon creation for confidential clients; null for public PKCE clients. */
  clientSecret: string | null;
}

export interface OidcAuthorizeContextDTO {
  client: {
    clientId: string;
    name: string;
    confidential: boolean;
    defaultIdentityId: string | null;
  };
  redirectUri: string;
  redirectHost: string;
  scopes: string[];
  federatedClaims?: OidcFederatedClaimsDTO;
  state: string | null;
  nonce: string | null;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  ownerEmail: string;
  identities: Array<{
    id: string;
    label: string;
    site: string;
    alias: string;
    status: AliasStatus;
  }>;
}
