/** OpenID Connect Relying Party client and authorization consent contracts. */

import type { AliasStatus } from './identity-types';

export interface OidcClientDTO {
  clientId: string;
  name: string;
  confidential: boolean;
  redirectUris: string[];
  allowedScopes: string[];
  identityId: string | null;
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
