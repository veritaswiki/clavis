import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { zeroize } from '@clavis/shared';
import { DEFAULT_VAULT_AUTO_LOCK_MINUTES, type VaultKdf } from '@clavis/shared/types';
import { api } from './api';
import { useSession } from './session';

const AUTO_LOCK_MS = DEFAULT_VAULT_AUTO_LOCK_MINUTES * 60 * 1000;
const ACTIVITY_EVENTS = ['pointerdown', 'keydown', 'scroll'] as const;

interface VaultValue {
  key: CryptoKey | null;
  kdf: VaultKdf | null;
  accountId: string | null;
  bridgeSymmetricKey: Uint8Array | null;
  unlocked: boolean;
  unlock: (masterPassphrase: string) => Promise<void>;
  lock: () => void;
  setBridgeSymmetricKey: (next: Uint8Array | null) => void;
  applyMigratedKey: (nextKey: CryptoKey, nextKdf: VaultKdf) => void;
  applyUnlockedKey: (nextKey: CryptoKey, nextKdf: VaultKdf, nextAccountId?: string | null) => void;
  autoLockMinutes: number;
}

const VaultContext = createContext<VaultValue | null>(null);

export function VaultProvider({ children }: { children: ReactNode }) {
  const { session } = useSession();
  const [key, setKey] = useState<CryptoKey | null>(null);
  const [kdf, setKdf] = useState<VaultKdf | null>(null);
  const [accountId, setAccountId] = useState<string | null>(null);
  const [bridgeSymmetricKey, setBridgeKeyState] = useState<Uint8Array | null>(null);
  const lastActivity = useRef<number>(Date.now());
  const lockGenerationRef = useRef<number>(0);
  const liveBridgeKeyRef = useRef<Uint8Array | null>(null);

  const setBridgeSymmetricKey = useCallback((next: Uint8Array | null) => {
    const copy = next ? new Uint8Array(next) : null;
    const previousLive = liveBridgeKeyRef.current;
    if (previousLive && previousLive !== copy) {
      zeroize(previousLive);
    }
    liveBridgeKeyRef.current = copy;
    setBridgeKeyState((prev) => {
      if (prev && prev !== copy) zeroize(prev);
      return copy;
    });
  }, []);

  const lock = useCallback(() => {
    lockGenerationRef.current += 1;
    setKey(null);
    setKdf(null);
    setAccountId(null);
    zeroize(liveBridgeKeyRef.current);
    liveBridgeKeyRef.current = null;
    setBridgeKeyState((prev) => {
      zeroize(prev);
      return null;
    });
    lastActivity.current = Date.now();
  }, []);

  const applyMigratedKey = useCallback((nextKey: CryptoKey, nextKdf: VaultKdf) => {
    setKey(nextKey);
    setKdf(nextKdf);
    lastActivity.current = Date.now();
  }, []);

  const applyUnlockedKey = useCallback(
    (nextKey: CryptoKey, nextKdf: VaultKdf, nextAccountId?: string | null) => {
      setKey(nextKey);
      setKdf(nextKdf);
      setAccountId(nextAccountId ?? session?.owner?.id ?? null);
      lastActivity.current = Date.now();
    },
    [session?.owner?.id],
  );

  const unlock = useCallback(
    async (masterPassphrase: string) => {
      const gen = lockGenerationRef.current;
      const [vaultKey, { unlockVaultMaterial }] = await Promise.all([
        api.getVaultKey(),
        import('@clavis/shared'),
      ]);
      if (lockGenerationRef.current !== gen) return;
      const material = await unlockVaultMaterial(masterPassphrase, vaultKey, {
        fallbackAccountId: session?.owner?.id ?? null,
      });
      try {
        if (lockGenerationRef.current !== gen) return;
        setKey(material.key);
        setKdf(vaultKey.kdf);
        setAccountId(material.accountId);
        setBridgeSymmetricKey(material.bridgeSymmetricKey);
        lastActivity.current = Date.now();
      } finally {
        zeroize(material.bridgeSymmetricKey);
      }
    },
    [session?.owner?.id, setBridgeSymmetricKey],
  );

  useEffect(() => {
    return () => {
      lockGenerationRef.current += 1;
      zeroize(liveBridgeKeyRef.current);
      liveBridgeKeyRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (!session?.authenticated) lock();
  }, [session?.authenticated, lock]);

  useEffect(() => {
    if (key && !accountId && session?.owner?.id) {
      setAccountId(session.owner.id);
    }
  }, [key, accountId, session?.owner?.id]);

  useEffect(() => {
    const onUnauthorized = () => lock();
    window.addEventListener('clavis:unauthorized', onUnauthorized);
    return () => window.removeEventListener('clavis:unauthorized', onUnauthorized);
  }, [lock]);

  useEffect(() => {
    if (!key) return;
    const markActive = () => {
      lastActivity.current = Date.now();
    };
    for (const event of ACTIVITY_EVENTS) {
      window.addEventListener(event, markActive, { passive: true });
    }
    const timer = window.setInterval(() => {
      if (Date.now() - lastActivity.current >= AUTO_LOCK_MS) lock();
    }, 30_000);
    return () => {
      for (const event of ACTIVITY_EVENTS) {
        window.removeEventListener(event, markActive);
      }
      window.clearInterval(timer);
    };
  }, [key, lock]);

  const value = useMemo(
    () => ({
      key,
      kdf,
      accountId,
      bridgeSymmetricKey,
      unlocked: key !== null,
      unlock,
      lock,
      setBridgeSymmetricKey,
      applyMigratedKey,
      applyUnlockedKey,
      autoLockMinutes: DEFAULT_VAULT_AUTO_LOCK_MINUTES,
    }),
    [
      key,
      kdf,
      accountId,
      bridgeSymmetricKey,
      unlock,
      lock,
      setBridgeSymmetricKey,
      applyMigratedKey,
      applyUnlockedKey,
    ],
  );

  return <VaultContext.Provider value={value}>{children}</VaultContext.Provider>;
}

export function useVault(): VaultValue {
  const value = useContext(VaultContext);
  if (!value) throw new Error('useVault must be used inside VaultProvider');
  return value;
}
