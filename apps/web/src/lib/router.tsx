import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type AnchorHTMLAttributes,
  type ReactNode,
} from 'react';

export interface ParsedRoute {
  path: string;
  search: string;
  full: string;
}

export function parseRouteUrl(value: string): ParsedRoute {
  const withoutHash = value.split('#')[0] ?? '/';
  const qIndex = withoutHash.indexOf('?');
  const rawPath = qIndex >= 0 ? withoutHash.slice(0, qIndex) : withoutHash;
  const rawSearch = qIndex >= 0 ? withoutHash.slice(qIndex) : '';
  const prefixed = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
  const path = prefixed.length > 1 && prefixed.endsWith('/') ? prefixed.slice(0, -1) : prefixed;
  const search = rawSearch.length > 1 ? rawSearch : '';
  return { path, search, full: `${path}${search}` };
}

/**
 * Redirects legacy deep links (e.g. older Web Push notifications pointing to
 * `/identities/:id`) onto their canonical console route.
 */
export function resolveLegacyRouteRedirect(path: string): string | null {
  const identityMatch = path.match(/^\/identities\/([^/]+)$/);
  if (!identityMatch) return null;
  let decoded = identityMatch[1]!;
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    // Keep raw segment if percent-encoding is malformed
  }
  return `/mail?identity=${encodeURIComponent(decoded)}`;
}

const ASCII_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

/** Validates a same-origin relative redirect target (rejecting protocol-relative URLs and ASCII control chars). */
export function resolveSafeNextPath(raw: string | null): string {
  if (
    !raw ||
    !raw.startsWith('/') ||
    raw.startsWith('//') ||
    raw.startsWith('/\\') ||
    ASCII_CONTROL_CHAR_RE.test(raw)
  ) {
    return '/';
  }
  return raw;
}

interface RouterValue {
  path: string;
  search: string;
  searchParams: URLSearchParams;
  navigate: (to: string, options?: { replace?: boolean }) => void;
}

const RouterContext = createContext<RouterValue | null>(null);

export function RouterProvider({ children }: { children: ReactNode }) {
  const [route, setRoute] = useState<ParsedRoute>(() =>
    parseRouteUrl(`${window.location.pathname}${window.location.search}`),
  );

  useEffect(() => {
    const onPop = () =>
      setRoute(parseRouteUrl(`${window.location.pathname}${window.location.search}`));
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((to: string, options: { replace?: boolean } = {}) => {
    const next = parseRouteUrl(to);
    const current = parseRouteUrl(`${window.location.pathname}${window.location.search}`);
    if (next.full === current.full) return;
    if (options.replace) window.history.replaceState(null, '', next.full);
    else window.history.pushState(null, '', next.full);
    const pathChanged = next.path !== current.path;
    setRoute(next);
    if (pathChanged) {
      window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
    }
  }, []);

  const searchParams = useMemo(() => new URLSearchParams(route.search), [route.search]);
  const value = useMemo(
    () => ({ path: route.path, search: route.search, searchParams, navigate }),
    [route.path, route.search, searchParams, navigate],
  );
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter(): RouterValue {
  const value = useContext(RouterContext);
  if (!value) throw new Error('useRouter must be used inside RouterProvider');
  return value;
}

interface LinkProps extends AnchorHTMLAttributes<HTMLAnchorElement> {
  to: string;
  replace?: boolean;
}

export function Link({ to, replace, onClick, children, ...rest }: LinkProps) {
  const { navigate } = useRouter();
  return (
    <a
      href={to}
      {...rest}
      onClick={(event) => {
        onClick?.(event);
        if (
          event.defaultPrevented ||
          event.button !== 0 ||
          event.metaKey ||
          event.ctrlKey ||
          event.shiftKey ||
          event.altKey
        ) {
          return;
        }
        event.preventDefault();
        navigate(to, { replace });
      }}
    >
      {children}
    </a>
  );
}
