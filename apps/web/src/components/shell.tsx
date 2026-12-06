import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { CLAVIS_VERSION, type RealtimeEvent } from '@clavis/shared/types';
import { useI18n } from '../lib/i18n';
import { Link, useRouter } from '../lib/router';
import { isSetupComplete, useSession } from '../lib/session';
import { useVault } from '../lib/vault';
import { api } from '../lib/api';
import { gatewayApi, subscribeGatewaySummary } from '../lib/gateway-api';
import { useSlidingIndicator } from '../lib/motion';
import { useHoverPrefetch, useImpactFrame } from '../lib/interaction-craft';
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
import {
  AnimatedNumber,
  Button,
  Callout,
  DegradedBanner,
  Kbd,
  buttonClass,
  cn,
} from './ui';

const NAV = [
  { to: '/', labelKey: 'nav.overview', icon: GlobeIcon, shortcut: '1' },
  { to: '/vault', labelKey: 'nav.vault', icon: VaultIcon, shortcut: '2' },
  { to: '/mail', labelKey: 'nav.mail', icon: MailIcon, shortcut: '3' },
  { to: '/gateway', labelKey: 'nav.gateway', icon: CpuIcon, shortcut: '4' },
  { to: '/pair', labelKey: 'nav.extension', icon: ChromeIcon, shortcut: '5' },
  { to: '/settings', labelKey: 'nav.settings', icon: SettingsIcon, shortcut: '6' },
] as const;

function NavPrefetchItem({
  to,
  active,
  shortcut,
  label,
  icon: Icon,
  badge,
  registerRef,
  onPrefetchRoute,
}: {
  to: string;
  active: boolean;
  shortcut: string;
  label: string;
  icon: typeof GlobeIcon;
  badge?: ReactNode;
  registerRef: (el: HTMLElement | null) => void;
  onPrefetchRoute?: (path: string) => void;
}) {
  const prefetch = useHoverPrefetch(() => onPrefetchRoute?.(to), 80);
  return (
    <Link
      to={to}
      aria-current={active ? 'page' : undefined}
      onMouseEnter={prefetch.onMouseEnter}
      onMouseLeave={prefetch.onMouseLeave}
      onFocus={prefetch.onFocus}
      onBlur={prefetch.onBlur}
      className={cn(
        'group relative z-10 flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition-colors duration-150 ease-[var(--ease-apple)] active:scale-[0.99]',
        active
          ? 'font-medium text-fg-primary'
          : 'text-fg-muted hover:bg-surface-subtle hover:text-fg-primary',
      )}
    >
      <span
        ref={registerRef}
        className="pointer-events-none absolute inset-0"
        aria-hidden="true"
      />
      <Icon
        className={cn(
          'h-[17px] w-[17px] shrink-0 transition-colors duration-150',
          active ? 'text-brass-300' : 'text-fg-subtle group-hover:text-fg-secondary',
        )}
      />
      <span className="truncate">{label}</span>
      {badge ?? (
        <Kbd className="ml-auto opacity-0 transition-opacity duration-150 group-hover:opacity-80 group-focus-visible:opacity-80">
          {shortcut}
        </Kbd>
      )}
    </Link>
  );
}

export function Shell({
  children,
  onPrefetchRoute,
}: {
  children: ReactNode;
  onPrefetchRoute?: (path: string) => void;
}) {
  const { t } = useI18n();
  const { path, navigate } = useRouter();
  const { session, refresh } = useSession();
  const { unlocked, lock } = useVault();
  const toast = useToast();
  const lockImpact = useImpactFrame(110);
  const [mobileOpen, setMobileOpen] = useState(false);
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const menuButtonRef = useRef<HTMLButtonElement | null>(null);
  const drawerCloseRef = useRef<HTMLButtonElement | null>(null);

  const [pendingApprovals, setPendingApprovals] = useState(0);
  const [newMailCount, setNewMailCount] = useState(0);
  const pathRef = useRef(path);
  pathRef.current = path;
  const setupComplete = isSetupComplete(session);

  const activeNavItem = NAV.find((item) => item.to === path) ?? null;
  const activeNav = activeNavItem ? activeNavItem.to : null;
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
    lockImpact.trigger();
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
    <div className="min-h-dvh lg:grid lg:grid-cols-[240px_minmax(0,1fr)]">
      <a href="#main-content" className="skip-link">
        {t('nav.skipToMain')}
      </a>
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {activeNavItem ? `${t(activeNavItem.labelKey)} — Clavis` : ''}
      </div>
      <aside className="hidden border-r border-edge-subtle bg-surface-sidebar lg:sticky lg:top-0 lg:flex lg:h-dvh lg:flex-col lg:overflow-y-auto">
        <div className="px-5 pb-5 pt-6">
          <Link to="/" aria-label={t('nav.overviewAria')}>
            <Wordmark />
          </Link>
        </div>

        <nav className="flex-1 px-3" aria-label={t('nav.mainAria')}>
          <div ref={navContainerRef} className="relative space-y-0.5">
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
              const badge =
                item.to === '/mail' && newMailCount > 0 ? (
                  <span className="ml-auto animate-pop rounded-full bg-mint-400/20 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-mint-300 tabular-nums">
                    <AnimatedNumber value={newMailCount} />
                  </span>
                ) : item.to === '/gateway' && pendingApprovals > 0 ? (
                  <span className="ml-auto animate-pop rounded-full bg-brass-300 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-on-accent tabular-nums">
                    <AnimatedNumber value={pendingApprovals} />
                  </span>
                ) : undefined;
              return (
                <NavPrefetchItem
                  key={item.to}
                  to={item.to}
                  active={active}
                  shortcut={item.shortcut}
                  label={t(item.labelKey)}
                  icon={item.icon}
                  badge={badge}
                  registerRef={registerNavItem(item.to)}
                  onPrefetchRoute={onPrefetchRoute}
                />
              );
            })}
          </div>
        </nav>

        <div className="space-y-2.5 border-t border-edge-subtle p-3">
          <div className="space-y-1.5 px-1">
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-fg-subtle">{t('shell.appearance')}</span>
              <ThemeControl />
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-fg-subtle">{t('shell.language')}</span>
              <LanguageControl placement="up" />
            </div>
          </div>
          <div
            {...lockImpact.dataAttr}
            className={cn(
              'rounded-xl border border-edge-subtle bg-surface-subtle p-2.5',
              lockImpact.className,
            )}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11px] font-medium text-fg-secondary">
                <span className="relative h-3.5 w-3.5 shrink-0">
                  <UnlockIcon
                    className={cn(
                      'absolute inset-0 h-3.5 w-3.5 text-mint-400 transition-[opacity,transform] duration-200 ease-[var(--ease-spring)]',
                      unlocked ? 'scale-100 opacity-100' : 'scale-75 opacity-0',
                    )}
                  />
                  <LockIcon
                    className={cn(
                      'absolute inset-0 h-3.5 w-3.5 text-fg-subtle transition-[opacity,transform] duration-200 ease-[var(--ease-spring)]',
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
                  className="cursor-pointer rounded-md px-2 py-1 text-xs font-medium text-fg-muted transition-[color,background-color,transform] duration-150 hover:bg-surface-hover hover:text-fg-primary active:scale-95"
                >
                  {t('shell.lock')}
                </button>
              ) : (
                <Link
                  to="/vault"
                  className="rounded-md px-2 py-1 text-xs font-medium text-brass-300 transition-[color,background-color] duration-150 hover:bg-brass-300/10 hover:text-brass-200"
                >
                  {t('shell.unlock')}
                </Link>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2.5 border-t border-edge-subtle px-1 pt-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-edge bg-surface-hover font-mono text-[10px] font-semibold text-fg-secondary">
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
              className="flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-md text-fg-subtle transition-[background-color,color,transform] duration-150 hover:bg-coral-500/10 hover:text-coral-300 active:scale-90"
              aria-label={t('shell.signOut')}
              title={t('shell.signOut')}
            >
              <LogOutIcon className="h-4 w-4" />
            </button>
          </div>
          <div className="px-1 font-mono text-[10px] text-fg-subtle tabular-nums">
            {t('shell.versionLine', { version: CLAVIS_VERSION })}
          </div>
        </div>
      </aside>

      <div className="min-w-0">
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-edge-subtle bg-surface-topbar px-4 py-2.5 backdrop-blur-md lg:hidden">
          <Link to="/" aria-label={t('nav.overviewAria')} className="shrink-0">
            <Wordmark compact />
          </Link>
          <div className="flex shrink-0 items-center gap-2.5">
            {unlocked ? (
              <button
                type="button"
                onClick={handleLock}
                className="interactive-lift inline-flex min-h-[44px] shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-full border border-mint-400/25 bg-mint-400/10 px-3 text-xs font-medium text-mint-300"
                title={t('shell.clickToLock')}
              >
                <UnlockIcon className="h-3.5 w-3.5 shrink-0" />
                {t('shell.unlocked')}
              </button>
            ) : (
              <Link
                to="/vault"
                className="interactive-lift inline-flex min-h-[44px] shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-edge bg-surface-subtle px-3 text-xs font-medium text-fg-secondary"
                title={t('shell.openVaultToUnlock')}
              >
                <LockIcon className="h-3.5 w-3.5 shrink-0" />
                {t('shell.locked')}
              </Link>
            )}
            <button
              ref={menuButtonRef}
              type="button"
              onClick={() => setMobileOpen(true)}
              className="interactive-lift relative flex h-11 w-11 shrink-0 cursor-pointer items-center justify-center rounded-lg border border-edge text-fg-secondary hover:border-edge-strong hover:text-fg-primary"
              aria-label={t('nav.openNavAria')}
              aria-expanded={mobileOpen}
            >
              <MenuIcon className="h-5 w-5" />
              {pendingApprovals > 0 || newMailCount > 0 ? (
                <span className="absolute right-2 top-2 h-2 w-2 rounded-full bg-brass-300 ring-2 ring-surface-canvas" />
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
                'surface-modal absolute right-3 top-3 max-h-[calc(100dvh-1.5rem)] w-[min(86vw,320px)] overflow-y-auto overscroll-contain rounded-xl border p-4',
                drawerDismissedByDrag
                  ? ''
                  : mobileClosing
                    ? 'animate-drawer-out'
                    : 'animate-drawer-in',
              )}
            >
              <div className="mb-3 flex items-center justify-between">
                <Wordmark compact />
                <button
                  ref={drawerCloseRef}
                  type="button"
                  onClick={() => setMobileOpen(false)}
                  className="flex h-11 w-11 cursor-pointer items-center justify-center rounded-lg text-fg-muted transition-[background-color,color,transform] duration-150 hover:bg-surface-hover hover:text-fg-primary active:scale-90"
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
                        'flex min-h-[44px] items-center gap-3 rounded-lg px-3 py-2 text-sm transition-[background-color,color] duration-150',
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
              <div className="mt-4 space-y-2.5 border-t border-edge-subtle pt-3">
                <div className="flex items-center justify-between px-1">
                  <span className="text-xs text-fg-muted">{t('shell.appearance')}</span>
                  <ThemeControl />
                </div>
                <div className="flex items-center justify-between px-1">
                  <span className="text-xs text-fg-muted">{t('shell.language')}</span>
                  <LanguageControl placement="up" />
                </div>
                <Button
                  type="button"
                  variant="secondary"
                  size="md"
                  className="w-full"
                  onClick={logout}
                >
                  <LogOutIcon className="h-4 w-4" />
                  {t('shell.signOut')}
                </Button>
              </div>
            </div>
          </div>
        ) : null}

        <main id="main-content" tabIndex={-1} className="clavis-container mx-auto w-full max-w-6xl px-4 py-6 outline-none sm:px-6 lg:px-10 lg:py-10">
          <DegradedBanner />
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
          <footer className="clavis-footer mt-12 flex flex-wrap items-center justify-between gap-2 border-t border-edge-subtle pt-5 text-[11px] text-fg-subtle">
            <span className="inline-flex items-center gap-1.5">
              <BanIcon className="h-3 w-3" />
              {t('shell.footerNoTrackers')}
            </span>
            <span className="font-mono">Cloudflare · Workers · DO SQLite</span>
          </footer>
        </main>
      </div>
    </div>
  );
}
