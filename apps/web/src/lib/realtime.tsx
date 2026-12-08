import {
  createContext,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { API_PATHS, type RealtimeEvent } from '@clavis/shared/types';
import { ApiError, api } from './api';
import { useSession } from './session';

type RealtimeListener = (event: RealtimeEvent) => void;

export type RealtimeConnectionStatus = 'idle' | 'connecting' | 'connected' | 'polling' | 'offline';

export interface RealtimeStatusSnapshot {
  status: RealtimeConnectionStatus;
  retryCount: number;
  lastEventAt: number | null;
}

interface RealtimeHub {
  subscribe: (listener: RealtimeListener) => () => void;
  getStatus: () => RealtimeStatusSnapshot;
  subscribeStatus: (listener: () => void) => () => void;
}

const RealtimeContext = createContext<RealtimeHub | null>(null);
const IDLE_STATUS: RealtimeStatusSnapshot = { status: 'idle', retryCount: 0, lastEventAt: null };

function notifySafe<TArgs extends unknown[]>(
  listeners: Iterable<(...args: TArgs) => void>,
  ...args: TArgs
): void {
  for (const listener of listeners) {
    try {
      listener(...args);
    } catch (err) {
      void err;
    }
  }
}

export function RealtimeProvider({ children }: { children: ReactNode }) {
  const { session } = useSession();
  const authenticated = Boolean(session?.authenticated);
  const listenersRef = useRef(new Set<RealtimeListener>());
  const statusListenersRef = useRef(new Set<() => void>());
  const statusRef = useRef<RealtimeStatusSnapshot>(IDLE_STATUS);

  const setStatus = (next: RealtimeStatusSnapshot) => {
    statusRef.current = next;
    notifySafe(statusListenersRef.current);
  };

  const hubRef = useRef<RealtimeHub>({
    subscribe(listener) {
      listenersRef.current.add(listener);
      return () => {
        listenersRef.current.delete(listener);
      };
    },
    getStatus: () => statusRef.current,
    subscribeStatus(listener) {
      statusListenersRef.current.add(listener);
      return () => {
        statusListenersRef.current.delete(listener);
      };
    },
  });

  useEffect(() => {
    if (!authenticated) {
      setStatus(IDLE_STATUS);
      return;
    }
    let stopped = false;
    let source: EventSource | null = null;
    let retry: number | undefined;
    let pollTimer: number | undefined;
    let backoff = 1500;
    let retryCount = 0;
    let connectEpoch = 0;
    let connecting = false;

    const clearPoll = () => {
      if (pollTimer !== undefined) {
        window.clearInterval(pollTimer);
        pollTimer = undefined;
      }
    };

    const clearRetry = () => {
      if (retry !== undefined) {
        window.clearTimeout(retry);
        retry = undefined;
      }
    };

    const startPollingFallback = () => {
      if (pollTimer !== undefined || stopped) return;
      pollTimer = window.setInterval(() => {
        if (stopped || (typeof navigator !== 'undefined' && navigator.onLine === false)) return;
        notifySafe(listenersRef.current, { type: 'ready' } as RealtimeEvent);
      }, 15_000);
    };

    const scheduleReconnect = () => {
      retryCount += 1;
      const offlineNow = typeof navigator !== 'undefined' && navigator.onLine === false;
      setStatus({
        status: offlineNow ? 'offline' : retryCount >= 2 ? 'polling' : 'connecting',
        retryCount,
        lastEventAt: statusRef.current.lastEventAt,
      });
      if (!offlineNow && retryCount >= 2) startPollingFallback();
      if (!offlineNow) {
        retry = window.setTimeout(connect, backoff);
        backoff = Math.min(15_000, Math.round(backoff * 1.6));
      }
    };

    const connect = async () => {
      if (stopped) return;
      if (typeof navigator !== 'undefined' && navigator.onLine === false) {
        setStatus({ status: 'offline', retryCount, lastEventAt: statusRef.current.lastEventAt });
        return;
      }
      const epoch = ++connectEpoch;
      connecting = true;
      clearRetry();
      setStatus({
        status: retryCount >= 2 ? 'polling' : 'connecting',
        retryCount,
        lastEventAt: statusRef.current.lastEventAt,
      });
      try {
        const { ticket } = await api.realtimeTicket();
        if (stopped || epoch !== connectEpoch) return;
        source?.close();
        const nextSource = new EventSource(
          `${API_PATHS.realtimeSse}?ticket=${encodeURIComponent(ticket)}`,
        );
        source = nextSource;
        nextSource.onmessage = (event) => {
          if (stopped || source !== nextSource) return;
          try {
            const parsed = JSON.parse(event.data) as RealtimeEvent;
            if (parsed.type === 'ready') {
              backoff = 1500;
              retryCount = 0;
              clearPoll();
            }
            setStatus({ status: 'connected', retryCount: 0, lastEventAt: Date.now() });
            notifySafe(listenersRef.current, parsed);
          } catch (err) {
            void err;
          }
        };
        nextSource.onerror = () => {
          nextSource.close();
          if (source === nextSource) source = null;
          if (stopped || epoch !== connectEpoch) return;
          scheduleReconnect();
        };
      } catch (error) {
        if (stopped || epoch !== connectEpoch) return;
        if (error instanceof ApiError && error.status === 401) return;
        scheduleReconnect();
      } finally {
        if (epoch === connectEpoch) connecting = false;
      }
    };

    const onOnline = () => {
      if (stopped || connecting) return;
      if (!source || source.readyState === EventSource.CLOSED) {
        backoff = 1500;
        retryCount = 0;
        clearPoll();
        void connect();
      }
    };

    const onOffline = () => {
      if (stopped) return;
      connectEpoch += 1;
      connecting = false;
      clearRetry();
      source?.close();
      source = null;
      clearPoll();
      setStatus({ status: 'offline', retryCount, lastEventAt: statusRef.current.lastEventAt });
    };

    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    void connect();
    return () => {
      stopped = true;
      connectEpoch += 1;
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
      clearRetry();
      clearPoll();
      source?.close();
      source = null;
    };
  }, [authenticated]);

  return (
    <RealtimeContext.Provider value={hubRef.current}>
      {children}
    </RealtimeContext.Provider>
  );
}

export function useRealtime(onEvent: RealtimeListener, enabled = true): void {
  const hub = useContext(RealtimeContext);
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;

  useEffect(() => {
    if (!enabled || !hub) return;
    return hub.subscribe((event) => handlerRef.current(event));
  }, [hub, enabled]);
}

export function useRealtimeStatus(): RealtimeStatusSnapshot {
  const hub = useContext(RealtimeContext);
  const [snapshot, setSnapshot] = useState<RealtimeStatusSnapshot>(
    () => hub?.getStatus() ?? IDLE_STATUS,
  );

  useEffect(() => {
    if (!hub) return;
    setSnapshot(hub.getStatus());
    return hub.subscribeStatus(() => setSnapshot(hub.getStatus()));
  }, [hub]);

  return snapshot;
}
