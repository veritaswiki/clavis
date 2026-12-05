import { Suspense, lazy, useEffect } from 'react';
import { resolveSafeNextPath } from '@clavis/shared/host';
import { I18nProvider, useI18n } from './lib/i18n';
import { RealtimeProvider } from './lib/realtime';
import { RouterProvider, resolveLegacyRouteRedirect, useRouter } from './lib/router';
import { SessionProvider, useSession } from './lib/session';
import { VaultProvider } from './lib/vault';
import { ToastProvider } from './lib/toast';
import { ThemeProvider } from './lib/theme';
import { Shell } from './components/shell';
import { ToastViewport } from './components/toast-viewport';
import { LogoMark, Wordmark } from './components/clavis-widgets';
import { Button, ErrorBoundary, Skeleton, SkeletonCard, StandaloneLayout } from './components/ui';
import { RefreshIcon } from './components/icons';

const SetupPage = lazy(() => import('./pages/setup').then((m) => ({ default: m.SetupPage })));
const LoginPage = lazy(() => import('./pages/login').then((m) => ({ default: m.LoginPage })));
const DashboardPage = lazy(() =>
  import('./pages/dashboard').then((m) => ({ default: m.DashboardPage })),
);
const VaultPage = lazy(() => import('./pages/vault').then((m) => ({ default: m.VaultPage })));
const MailPage = lazy(() => import('./pages/mail').then((m) => ({ default: m.MailPage })));
const GatewayPage = lazy(() => import('./pages/gateway').then((m) => ({ default: m.GatewayPage })));
const ShareClaimPage = lazy(() =>
  import('./pages/share').then((m) => ({ default: m.ShareClaimPage })),
);
const PairPage = lazy(() => import('./pages/pair').then((m) => ({ default: m.PairPage })));
const SettingsPage = lazy(() =>
  import('./pages/settings').then((m) => ({ default: m.SettingsPage })),
);
const OidcConsentPage = lazy(() =>
  import('./pages/oidc-consent').then((m) => ({ default: m.OidcConsentPage })),
);
const NotFoundPage = lazy(() =>
  import('./pages/not-found').then((m) => ({ default: m.NotFoundPage })),
);

function extractShareId(path: string): string | null {
  const match = path.match(/^\/share\/([^/]+)$/);
  return match ? decodeURIComponent(match[1]) : null;
}

export function App() {
  return (
    <I18nProvider>
      <ThemeProvider>
        <RouterProvider>
          <SessionProvider>
            <RealtimeProvider>
              <VaultProvider>
                <ToastProvider>
                  <ErrorBoundary>
                    <AppFrame />
                  </ErrorBoundary>
                  <ToastViewport />
                </ToastProvider>
              </VaultProvider>
            </RealtimeProvider>
          </SessionProvider>
        </RouterProvider>
      </ThemeProvider>
    </I18nProvider>
  );
}

function AppFrame() {
  const { loading, session, error, refresh } = useSession();
  const { path, search, searchParams, navigate } = useRouter();
  const shareId = extractShareId(path);
  const legacyRedirect = resolveLegacyRouteRedirect(path);

  useEffect(() => {
    if (shareId) return;
    if (loading || !session) return;
    if (!session.setup.ownerCreated) {
      if (path !== '/setup') navigate('/setup', { replace: true });
      return;
    }
    if (!session.authenticated && path !== '/login' && path !== '/setup') {
      const target =
        path === '/oauth/consent'
          ? `/login?next=${encodeURIComponent(`${path}${search}`)}`
          : '/login';
      navigate(target, { replace: true });
      return;
    }
    if (session.authenticated && path === '/login') {
      const next = resolveSafeNextPath(searchParams.get('next'));
      if (next.startsWith('/oauth/authorize')) window.location.assign(next);
      else navigate(next, { replace: true });
      return;
    }
    if (session.authenticated && legacyRedirect) {
      navigate(legacyRedirect, { replace: true });
    }
  }, [loading, session, path, search, searchParams, navigate, shareId, legacyRedirect]);

  if (shareId) {
    return (
      <Suspense fallback={<Splash />}>
        <ShareClaimPage shareId={shareId} />
      </Suspense>
    );
  }
  if (loading) return <Splash />;
  if (error && !session) return <ErrorScreen message={error} onRetry={() => void refresh()} />;
  if (!session) return <Splash />;
  if (!session.setup.ownerCreated && path !== '/setup') return <Splash />;
  if (!session.authenticated && path !== '/login' && path !== '/setup') return <Splash />;
  if (session.authenticated && legacyRedirect) return <Splash />;

  return <RouteView path={path} />;
}

function prefetchRoute(path: string): void {
  switch (path) {
    case '/':
      void import('./pages/dashboard');
      break;
    case '/vault':
      void import('./pages/vault');
      break;
    case '/mail':
      void import('./pages/mail');
      break;
    case '/gateway':
      void import('./pages/gateway');
      break;
    case '/pair':
      void import('./pages/pair');
      break;
    case '/settings':
      void import('./pages/settings');
      break;
    default:
      break;
  }
}

function RouteView({ path }: { path: string }) {
  if (path === '/setup') {
    return (
      <Suspense fallback={<Splash />}>
        <SetupPage />
      </Suspense>
    );
  }
  if (path === '/login') {
    return (
      <Suspense fallback={<Splash />}>
        <LoginPage />
      </Suspense>
    );
  }
  if (path === '/oauth/consent') {
    return (
      <Suspense fallback={<Splash />}>
        <OidcConsentPage />
      </Suspense>
    );
  }

  return (
    <Shell onPrefetchRoute={prefetchRoute}>
      <div key={path} className="animate-panel-swap">
        <ErrorBoundary resetKey={path}>
          <Suspense fallback={<PageFallback />}>
            {path === '/' ? <DashboardPage /> : null}
            {path === '/vault' ? <VaultPage /> : null}
            {path === '/mail' ? <MailPage /> : null}
            {path === '/gateway' ? <GatewayPage /> : null}
            {path === '/pair' ? <PairPage /> : null}
            {path === '/settings' ? <SettingsPage /> : null}
            {!['/', '/vault', '/mail', '/gateway', '/pair', '/settings'].includes(path) ? (
              <NotFoundPage />
            ) : null}
          </Suspense>
        </ErrorBoundary>
      </div>
    </Shell>
  );
}

function PageFallback() {
  return (
    <div className="space-y-4 py-2">
      <Skeleton className="h-8 w-56" />
      <Skeleton className="h-4 w-80 max-w-full" />
      <div className="grid gap-4 pt-2 sm:grid-cols-2 lg:grid-cols-3">
        <SkeletonCard />
        <SkeletonCard />
        <SkeletonCard />
      </div>
    </div>
  );
}

function Splash() {
  const { t } = useI18n();
  return (
    <div className="grain flex min-h-screen flex-col items-center justify-center px-6">
      <div className="animate-rise flex flex-col items-center">
        <LogoMark className="h-12 w-12 rounded-2xl" />
        <div className="mt-4 font-display text-2xl tracking-wide text-fg-primary">Clavis</div>
        <div className="mt-2 flex items-center gap-2 text-[10px] uppercase tracking-[0.24em] text-fg-subtle">
          <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-brass-300" />
          {t('app.openingKeyring')}
        </div>
        <div className="mt-6 h-0.5 w-40 overflow-hidden rounded-full bg-surface-hover">
          <div className="h-full w-full animate-shimmer bg-brass-300/35" />
        </div>
      </div>
    </div>
  );
}

function ErrorScreen({ message, onRetry }: { message: string; onRetry: () => void }) {
  const { t } = useI18n();
  return (
    <StandaloneLayout>
      <div className="surface-card animate-rise w-full max-w-md rounded-2xl border p-7 text-center">
        <div className="flex justify-center">
          <Wordmark compact />
        </div>
        <h1 className="mt-7 font-display text-2xl tracking-tight text-fg-primary">{t('app.cannotReachWorker')}</h1>
        <p className="mt-2 text-sm leading-relaxed text-fg-muted">
          {t('app.cannotReachWorkerDesc', { message })}
        </p>
        <Button onClick={onRetry} className="mt-6">
          <RefreshIcon className="h-4 w-4" />
          {t('app.tryAgain')}
        </Button>
      </div>
    </StandaloneLayout>
  );
}
