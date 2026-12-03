import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { CLAVIS_VERSION, type RealtimeEvent } from '@clavis/shared/types';
import { useI18n } from '../lib/i18n';
import { Link, useRouter } from '../lib/router';
import { isSetupComplete, useSession } from '../lib/session';
import { useVault } from '../lib/vault';
import { api } from '../lib/api';
import { gatewayApi, subscribeGatewaySummary } from '../lib/gateway-api';
import { useSlidingIndicator } from '../lib/motion';
import { useRealtime } from '../lib/realtime';
import { useToast } from '../lib/toast';
import { useDismissibleLayer } from '../lib/use-dismissible-layer';
import {
  BanIcon,
  ChromeIcon,
  CpuIcon,
  GlobeIcon,
  LockIcon,
  LogOutIcon,
  MailIcon,
  MenuIcon,
  SettingsIcon,
  UnlockIcon,
  VaultIcon,
  XIcon,
} from '../components/icons';
import { ThemeControl, Wordmark } from './clavis-widgets';
import { LanguageControl } from './language-control';
import { AnimatedNumber, Button, Callout, buttonClass, cn } from './ui';

const NAV = [
  { to: '/', labelKey: 'nav.overview', icon: GlobeIcon },
  { to: '/vault', labelKey: 'nav.vault', icon: VaultIcon },
  { to: '/mail', labelKey: 'nav.mail', icon: MailIcon },
  { to: '/gateway', labelKey: 'nav.gateway', icon: CpuIcon },
  { to: '/pair', labelKey: 'nav.extension', icon: ChromeIcon },
  { to: '/settings', labelKey: 'nav.settings', icon: SettingsIcon },
] as const;

export function Shell({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const { path, navigate } = useRouter();
  const { session, refresh } = useSession();
  const { unlocked, lock } = useVault();
  const toast = useToast();
  const [mobileOpen, setMobileOpen] = useState(false);
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const menuButtonRef = useRef<HTMLButtonElement | null>(null);
  const drawerCloseRef = useRef<HTMLButtonElement | null>(null);

  const [pendingApprovals, setPendingApprovals] = useState(0);
  const [newMailCount, setNewMailCount] = useState(0);
  const pathRef = useRef(path);
  pathRef.current = path;
  const setupComplete = isSetupComplete(session);

  const activeNav = NAV.some((item) => item.to === path) ? path : null;
  const { containerRef: navContainerRef, registerItem: registerNavItem, rect: navRect } =
    useSlidingIndicator(activeNav);

  // Close mobile drawer on route change and clear session new-mail count when opening Mail
  useEffect(() => {
    setMobileOpen(false);
    if (path === '/mail') setNewMailCount(0);
  }, [path]);

  // Auto-close mobile drawer if viewport widens to desktop breakpoint (lg: 1024px)
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(min-width: 1024px)');
    const onChange = () => {
      if (mq.matches) setMobileOpen(false);
    };
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const {
    rendered: mobileRendered,
    closing: mobileClosing,
    dragOffset: drawerDragX,
    dragging: drawerDragging,
    dismissedByDrag: drawerDismissedByDrag,
    backdropOpacity: drawerBackdropOpacity,
    pointerHandlers: drawerPointerHandlers,
  } = useDismissibleLayer({
    open: mobileOpen,
    onClose: () => setMobileOpen(false),
    containerRef: drawerRef,
    initialFocusRef: drawerCloseRef,
    returnFocusRef: menuButtonRef,
    axis: 'x',
    ignoreTargetSelector: 'button, a',
    rubberBandFactor: 0.18,
    distanceThreshold: 84,
    velocityDistanceThreshold: 32,
    velocityThreshold: 0.45,
    dismissOffset: () => 360,
    backdropFadeDivisor: 280,
  });

  const refreshApprovalCount = useCallback(async () => {
    if (!session?.authenticated || pathRef.current === '/gateway') return;
    try {
      const s = await gatewayApi.summary();
      setPendingApprovals(s.pendingApprovalCount);
    } catch {
      // Ignore transient errors in shell badge
    }
  }, [session?.authenticated]);

  useEffect(() => subscribeGatewaySummary((s) => setPendingApprovals(s.pendingApprovalCount)), []);

  useEffect(() => {
    void refreshApprovalCount();
  }, [refreshApprovalCount]);

  useRealtime(
    (event: RealtimeEvent) => {
      if (
        event.type === 'ready' ||
        event.type === 'gateway.approval_requested' ||
        event.type === 'gateway.approval_resolved' ||
        event.type === 'gateway.activity'
      ) {
        if (pathRef.current !== '/gateway') void refreshApprovalCount();
      } else if (event.type === 'mail.received' && pathRef.current !== '/mail') {
        setNewMailCount((c) => c + 1);
      }
    },
    Boolean(session?.authenticated),
  );

  const handleLock = () => {
    lock();
    toast.push(t('shell.vaultLockedToast'), 'info');
  };

  const logout = async () => {
    try {
      await api.logout();
    } catch {
      toast.push(t('shell.signOutOfflineError'), 'error');
    }
    lock();
    await refresh();
    navigate('/login', { replace: true });
  };

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[248px_minmax(0,1fr)]">
      <aside className="hidden border-r border-edge-subtle bg-surface-sidebar backdrop-blur-xl lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col lg:overflow-y-auto">
        <div className="px-5 pb-6 pt-6">
          <Link to="/" aria-label={t('nav.overviewAria')}>
            <Wordmark />
          </Link>
        </div>

        <nav className="flex-1 px-3" aria-label={t('nav.mainAria')}>
          <div ref={navContainerRef} className="relative space-y-1">
            {navRect.ready ? (
              <div
                aria-hidden="true"
                className="pointer-events-none absolute left-0 right-0 top-0 rounded-lg border border-edge-subtle bg-surface-active shadow-[inset_2px_0_0_var(--color-brass-300)]"
                style={{
                  height: `${navRect.height}px`,
                  transform: `translate3d(0, ${navRect.y}px, 0)`,
                  transition: navRect.animate
                    ? 'transform 210ms var(--ease-snappy)'
                    : 'none',
                }}
              />
            ) : null}
            {NAV.map((item) => {
              const active = path === item.to;
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'group relative z-10 flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition-colors duration-150 ease-[var(--ease-apple)] active:scale-[0.99]',
                    active
                      ? 'font-medium text-fg-primary'
                      : 'text-fg-muted hover:bg-surface-subtle hover:text-fg-primary',
                  )}
                >
                  <span
                    ref={registerNavItem(item.to)}
                    className="pointer-events-none absolute inset-0"
                    aria-hidden="true"
                  />
                  <item.icon
                    className={cn(
                      'h-[17px] w-[17px] shrink-0 transition-colors duration-150',
                      active ? 'text-brass-300' : 'text-fg-subtle group-hover:text-fg-secondary',
                    )}
                  />
                  <span className="truncate">{t(item.labelKey)}</span>
                  {item.to === '/mail' && newMailCount > 0 ? (
                    <span className="ml-auto animate-pop rounded-full bg-mint-400/20 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-mint-300 tabular-nums">
                      <AnimatedNumber value={newMailCount} />
                    </span>
                  ) : null}
                  {item.to === '/gateway' && pendingApprovals > 0 ? (
                    <span className="ml-auto animate-pop rounded-full bg-brass-300 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-on-accent tabular-nums">
                      <AnimatedNumber value={pendingApprovals} />
                    </span>
                  ) : null}
                </Link>
              );
            })}
          </div>
        </nav>

        <div className="border-t border-edge-subtle p-3">
          <div className="mb-2 flex items-center justify-between px-1">
            <span className="text-[11px] text-fg-subtle">{t('shell.appearance')}</span>
            <ThemeControl />
          </div>
          <div className="mb-2.5 flex items-center justify-between px-1">
            <span className="text-[11px] text-fg-subtle">{t('shell.language')}</span>
            <LanguageControl placement="up" />
          </div>
          <div className="rounded-xl border border-edge-subtle bg-surface-subtle p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11px] uppercase tracking-[0.16em] text-fg-subtle">
                <span className="relative h-3.5 w-3.5 shrink-0">
                  <UnlockIcon
                    className={cn(
                      'absolute inset-0 h-3.5 w-3.5 text-mint-400 transition-[opacity,transform] duration-200 ease-[var(--ease-spring)]',
                      unlocked ? 'scale-100 opacity-100' : 'scale-75 opacity-0',
                    )}
                  />
                  <LockIcon
                    className={cn(
                      'absolute inset-0 h-3.5 w-3.5 transition-[opacity,transform] duration-200 ease-[var(--ease-spring)]',
                      unlocked ? 'scale-75 opacity-0' : 'scale-100 opacity-100',
                    )}
                  />
                </span>
                {unlocked ? t('shell.vaultUnlocked') : t('shell.vaultLocked')}
              </div>
              {unlocked ? (
                <button
                  type="button"
                  onClick={handleLock}
                  className="rounded-md px-1.5 py-0.5 text-xs text-fg-muted transition-[color,background-color,transform] duration-150 hover:bg-surface-hover hover:text-fg-primary active:scale-95"
                >
                  {t('shell.lock')}
                </button>
              ) : (
                <Link
                  to="/vault"
                  className="rounded-md px-1.5 py-0.5 text-xs text-brass-300 transition-[color,background-color] duration-150 hover:bg-brass-300/10 hover:text-brass-200"
                >
                  {t('shell.unlock')}
                </Link>
              )}
            </div>
          </div>

          <div className="mt-3 flex items-center gap-2.5 px-1 py-1">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-edge bg-surface-hover text-[10px] font-semibold text-fg-secondary">
              {session?.owner?.email?.slice(0, 2).toUpperCase() ?? 'CL'}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-xs text-fg-primary">
                {session?.owner?.email ?? t('shell.ownerFallback')}
              </div>
              <div className="truncate font-mono text-[10px] text-fg-subtle">
                {session?.setup.domain ?? t('shell.noDomain')}
              </div>
            </div>
            <button
              type="button"
              onClick={logout}
              className="rounded-md p-1.5 text-fg-subtle transition-[background-color,color,transform] duration-150 hover:bg-surface-hover hover:text-coral-300 active:scale-90"
              aria-label={t('shell.signOut')}
              title={t('shell.signOut')}
            >
              <LogOutIcon className="h-4 w-4" />
            </button>
          </div>
          <div className="mt-2 px-1 pb-1 font-mono text-[10px] text-fg-subtle tabular-nums">
            {t('shell.versionLine', { version: CLAVIS_VERSION })}
          </div>
        </div>
      </aside>

      <div className="min-w-0">
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-edge-subtle bg-surface-topbar px-4 py-3 backdrop-blur-xl lg:hidden">
          <Link to="/" aria-label={t('nav.overviewAria')} className="shrink-0">
            <Wordmark compact />
          </Link>
          <div className="flex shrink-0 items-center gap-2">
            {unlocked ? (
              <button
                type="button"
                onClick={handleLock}
                className="interactive-lift inline-flex h-8 shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-mint-400/25 bg-mint-400/10 px-2.5 text-[11px] font-medium text-mint-300"
                title={t('shell.clickToLock')}
              >
                <UnlockIcon className="h-3 w-3 shrink-0" />
                {t('shell.unlocked')}
              </button>
            ) : (
              <Link
                to="/vault"
                className="interactive-lift inline-flex h-8 shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-edge bg-surface-subtle px-2.5 text-[11px] font-medium text-fg-secondary"
                title={t('shell.openVaultToUnlock')}
              >
                <LockIcon className="h-3 w-3 shrink-0" />
                {t('shell.locked')}
              </Link>
            )}
            <button
              ref={menuButtonRef}
              type="button"
              onClick={() => setMobileOpen(true)}
              className="interactive-lift relative flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-edge text-fg-secondary hover:border-edge-strong hover:text-fg-primary"
              aria-label={t('nav.openNavAria')}
              aria-expanded={mobileOpen}
            >
              <MenuIcon className="h-4 w-4" />
              {pendingApprovals > 0 || newMailCount > 0 ? (
                <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-brass-300 ring-2 ring-surface-canvas" />
              ) : null}
            </button>
          </div>
        </header>

        {mobileRendered ? (
          <div
            className="fixed inset-0 z-[60] lg:hidden"
            data-state={mobileClosing ? 'closing' : 'open'}
          >
            <div
              className={cn(
                'absolute inset-0 bg-surface-overlay backdrop-blur-[4px]',
                mobileClosing ? 'animate-fade-out' : 'animate-fade',
              )}
              style={
                drawerBackdropOpacity !== undefined
                  ? { opacity: drawerBackdropOpacity }
                  : undefined
              }
              onClick={() => setMobileOpen(false)}
              aria-hidden="true"
            />
            <div
              ref={drawerRef}
              tabIndex={-1}
              role="dialog"
              aria-modal="true"
              aria-label={t('nav.mainAria')}
              {...drawerPointerHandlers}
              style={
                drawerDragX !== 0 || drawerDragging || drawerDismissedByDrag
                  ? {
                      transform: `translate3d(${drawerDragX}px, 0, 0)`,
                      transition: drawerDragging
                        ? 'none'
                        : drawerDismissedByDrag
                          ? 'transform 155ms var(--ease-exit)'
                          : 'transform 200ms var(--ease-apple)',
                      touchAction: 'pan-y',
                    }
                  : { touchAction: 'pan-y' }
              }
              className={cn(
                'surface-modal absolute right-3 top-3 w-[min(86vw,320px)] rounded-2xl border p-4',
                drawerDismissedByDrag
                  ? ''
                  : mobileClosing
                    ? 'animate-drawer-out'
                    : 'animate-drawer-in',
              )}
            >
              <div className="mb-4 flex items-center justify-between">
                <Wordmark compact />
                <button
                  ref={drawerCloseRef}
                  type="button"
                  onClick={() => setMobileOpen(false)}
                  className="rounded-md p-1.5 text-fg-muted transition-[background-color,color,transform] duration-150 hover:bg-surface-hover hover:text-fg-primary active:scale-90"
                  aria-label={t('nav.closeNavAria')}
                >
                  <XIcon className="h-4 w-4" />
                </button>
              </div>
              <nav className="space-y-1">
                {NAV.map((item) => {
                  const active = path === item.to;
                  return (
                    <Link
                      key={item.to}
                      to={item.to}
                      aria-current={active ? 'page' : undefined}
                      className={cn(
                        'flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition-[background-color,color] duration-150',
                        active
                          ? 'bg-surface-active font-medium text-fg-primary shadow-[inset_2px_0_0_var(--color-brass-300)]'
                          : 'text-fg-secondary hover:bg-surface-subtle',
                      )}
                    >
                      <item.icon className={cn('h-4 w-4', active ? 'text-brass-300' : 'text-fg-muted')} />
                      {t(item.labelKey)}
                      {item.to === '/mail' && newMailCount > 0 ? (
                        <span className="ml-auto rounded-full bg-mint-400/20 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-mint-300 tabular-nums">
                          {newMailCount}
                        </span>
                      ) : null}
                      {item.to === '/gateway' && pendingApprovals > 0 ? (
                        <span className="ml-auto rounded-full bg-brass-300 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-on-accent tabular-nums">
                          {pendingApprovals}
                        </span>
                      ) : null}
                    </Link>
                  );
                })}
              </nav>
              <div className="mt-4 space-y-2 border-t border-edge-subtle pt-3">
                <div className="flex items-center justify-between px-1">
                  <span className="text-xs text-fg-muted">{t('shell.appearance')}</span>
                  <ThemeControl />
                </div>
                <div className="flex items-center justify-between px-1">
                  <span className="text-xs text-fg-muted">{t('shell.language')}</span>
                  <LanguageControl placement="up" />
                </div>
                <Button type="button" variant="secondary" size="sm" className="w-full" onClick={logout}>
                  <LogOutIcon className="h-4 w-4" />
                  {t('shell.signOut')}
                </Button>
              </div>
            </div>
          </div>
        ) : null}

        <main className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6 lg:px-10 lg:py-10">
          {!setupComplete ? (
            <div className="mb-6">
              <Callout tone="warning" title={t('shell.setupBannerTitle')}>
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <span>
                    {!session?.setup.domain
                      ? t('shell.setupNeedDomain')
                      : !session.setup.vaultConfigured
                        ? t('shell.setupNeedVault')
                        : t('shell.setupOneStep')}
                  </span>
                  <Link
                    to="/setup"
                    className={buttonClass('secondary', 'sm', 'shrink-0 border-amber-400/30 text-amber-100')}
                  >
                    {t('shell.resumeSetup')}
                  </Link>
                </div>
              </Callout>
            </div>
          ) : null}
          {children}
          <footer className="mt-12 flex flex-wrap items-center justify-between gap-2 border-t border-edge-subtle pt-5 text-[11px] text-fg-subtle">
            <span className="inline-flex items-center gap-1.5">
              <BanIcon className="h-3 w-3" />
              {t('shell.footerNoTrackers')}
            </span>
            <span className="font-mono">Cloudflare · Workers · DO SQLite · R2</span>
          </footer>
        </main>
      </div>
    </div>
  );
}
