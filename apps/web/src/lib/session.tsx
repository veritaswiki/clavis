import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { errorMessage } from '@clavis/shared/format';
import type { SessionDTO, SetupStateDTO } from '@clavis/shared/types';
import { api } from './api';

interface SessionValue {
  loading: boolean;
  session: SessionDTO | null;
  error: string | null;
  refresh: () => Promise<void>;
  setSession: (session: SessionDTO) => void;
  updateSetup: (setup: SetupStateDTO) => void;
}

const SessionContext = createContext<SessionValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [session, setSessionState] = useState<SessionDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const next = await api.getSession();
      setSessionState(next);
      setError(null);
    } catch (cause) {
      setError(errorMessage(cause, 'Could not reach the Clavis Worker'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const onUnauthorized = () => {
      setSessionState((current) =>
        current ? { ...current, authenticated: false, owner: null } : current,
      );
    };
    window.addEventListener('clavis:unauthorized', onUnauthorized);
    return () => window.removeEventListener('clavis:unauthorized', onUnauthorized);
  }, [refresh]);

  const setSession = useCallback((next: SessionDTO) => {
    setSessionState(next);
    setError(null);
  }, []);

  const updateSetup = useCallback((setup: SetupStateDTO) => {
    setSessionState((current) => (current ? { ...current, setup } : current));
  }, []);

  const value = useMemo(
    () => ({ loading, session, error, refresh, setSession, updateSetup }),
    [loading, session, error, refresh, setSession, updateSetup],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error('useSession must be used inside SessionProvider');
  return value;
}

export function isSetupComplete(session: SessionDTO | null): boolean {
  return Boolean(
    session?.setup.ownerCreated && session.setup.domain && session.setup.vaultConfigured,
  );
}
