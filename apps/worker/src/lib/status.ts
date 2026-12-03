import type { AliasStatus } from '@clavis/shared';

export function canTransition(from: AliasStatus, to: AliasStatus): boolean {
  if (from === to) return true;
  if (from === 'revoked') return false;
  if (to === 'revoked') return true;
  return (from === 'active' && to === 'paused') || (from === 'paused' && to === 'active');
}
