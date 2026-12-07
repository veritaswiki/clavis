import type { AliasStatus } from './identity-types';

export type MemorySpacePermission = 'read' | 'write' | 'transition' | 'admin';

export interface OidcFederatedClaimsDTO {
  memorySpaces?: string[];
  memoryPerms?: MemorySpacePermission[];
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
