import {
  createContext,
  useContext,
  useEffect,
  useRef,
  type ReactNode,
} from 'react';
import { API_PATHS, type RealtimeEvent } from '@clavis/shared/types';
import { ApiError, api } from './api';
import { useSession } from './session';

type RealtimeListener = (event: RealtimeEvent) => void;

interface RealtimeHub {
  subscribe: (listener: RealtimeListener) => () => void;
}

const RealtimeContext = createContext<RealtimeHub | null>(null);

/**
 * Single tab-wide SSE realtime hub (ADR-006).
 *
 * Maintains at most ONE authenticated `EventSource` connection per browser tab
 * using fresh single-use tickets on every connect/reconnect, and fans out incoming
 * frames (including `ready` catch-up frames) to all subscribed views via pub-sub.
 */
export function RealtimeProvider({ children }: { children: ReactNode }) {
  const { session } = useSession();
  const authenticated = Boolean(session?.authenticated);
  const listenersRef = useRef(new Set<RealtimeListener>());
  const hubRef = useRef<RealtimeHub>({
    subscribe(listener) {
      listenersRef.current.add(listener);
      return () => {
        listenersRef.current.delete(listener);
      };
    },
  });

  useEffect(() => {
    if (!authenticated) return;
    let stopped = false;
    let source: EventSource | null = null;
    let retry: number | undefined;
    let backoff = 1500;
    let connectEpoch = 0;
    let connecting = false;

    const connect = async () => {
      if (stopped) return;
      const epoch = ++connectEpoch;
      connecting = true;
      if (retry !== undefined) {
        window.clearTimeout(retry);
        retry = undefined;
      }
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
            }
            for (const listener of listenersRef.current) {
              listener(parsed);
            }
          } catch {
            // Ignore malformed frames; the stream stays usable.
          }
        };
        nextSource.onerror = () => {
          nextSource.close();
          if (source === nextSource) source = null;
          if (stopped || epoch !== connectEpoch) return;
          retry = window.setTimeout(connect, backoff);
          backoff = Math.min(15_000, Math.round(backoff * 1.6));
        };
      } catch (error) {
        if (stopped || epoch !== connectEpoch) return;
        if (error instanceof ApiError && error.status === 401) return;
        retry = window.setTimeout(connect, backoff);
        backoff = Math.min(15_000, Math.round(backoff * 1.6));
      } finally {
        if (epoch === connectEpoch) connecting = false;
      }
    };

    const onOnline = () => {
      if (stopped || connecting) return;
      if (!source || source.readyState === EventSource.CLOSED) {
        backoff = 1500;
        void connect();
      }
    };

    window.addEventListener('online', onOnline);
    void connect();
    return () => {
      stopped = true;
      connectEpoch += 1;
      window.removeEventListener('online', onOnline);
      if (retry !== undefined) window.clearTimeout(retry);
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

/**
 * Subscribes to the shared tab-wide SSE realtime stream without opening an extra connection.
 */
export function useRealtime(onEvent: RealtimeListener, enabled = true): void {
  const hub = useContext(RealtimeContext);
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;

  useEffect(() => {
    if (!enabled || !hub) return;
    return hub.subscribe((event) => handlerRef.current(event));
  }, [hub, enabled]);
}
