import type {
  CapabilityTokenDTO,
  SecretShareDTO,
  ServiceCredentialDTO,
  TrustWindowDTO,
  WebAuthnCredentialDTO,
} from '@clavis/shared';
import { CapabilityTokensCard } from './capability-tokens-card';
import { HumanShareCard } from './human-share-card';
import { PasskeysCard } from './passkeys-card';

export interface SharePasskeysTabProps {
  credentials: ServiceCredentialDTO[];
  passkeys: WebAuthnCredentialDTO[];
  trustWindows: TrustWindowDTO[];
  shares: SecretShareDTO[];
  capabilities: CapabilityTokenDTO[];
  onRefresh: () => Promise<void>;
}

export function GatewaySharePasskeysTab({
  credentials,
  passkeys,
  trustWindows,
  shares,
  capabilities,
  onRefresh,
}: SharePasskeysTabProps) {
  return (
    <div className="animate-panel-swap space-y-6">
      <PasskeysCard passkeys={passkeys} trustWindows={trustWindows} onRefresh={onRefresh} />
      <div className="grid gap-6 lg:grid-cols-2">
        <HumanShareCard shares={shares} onRefresh={onRefresh} />
        <CapabilityTokensCard
          credentials={credentials}
          capabilities={capabilities}
          onRefresh={onRefresh}
        />
      </div>
    </div>
  );
}
