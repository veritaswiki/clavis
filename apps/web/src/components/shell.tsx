import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from 'react';
import { CLAVIS_VERSION, type RealtimeEvent } from '@clavis/shared';
import { useI18n } from '../lib/i18n';
import { Link, useRouter } from '../lib/router';
import { isSetupComplete, useSession } from '../lib/session';
import { useVault } from '../lib/vault';
import { api } from '../lib/api';
import { gatewayApi } from '../lib/gateway-api';
import { lockBodyScroll, prefersReducedMotion, useSlidingIndicator } from '../lib/motion';
import { useRealtime } from '../lib/realtime';
import { useToast } from '../lib/toast';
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
import { LogoMark, ThemeControl, Wordmark } from './clavis-widgets';
import { LanguageControl } from './language-control';
import { AnimatedNumber, Callout, buttonClass, cn } from './ui';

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
  const [mobileRendered, setMobileRendered] = useState(false);
  const [mobileClosing, setMobileClosing] = useState(false);
  const [drawerDragX, setDrawerDragX] = useState(0);
  const [drawerDragging, setDrawerDragging] = useState(false);
  const [drawerDismissedByDrag, setDrawerDismissedByDrag] = useState(false);
  const dragStartXRef = useRef<number | null>(null);
  const dragStartTimeRef = useRef<number>(0);
  const menuButtonRef = useRef<HTMLButtonElement | null>(null);
  const drawerCloseRef = useRef<HTMLButtonElement | null>(null);

  const [pendingApprovals, setPendingApprovals] = useState(0);
  const [newMailCount, setNewMailCount] = useState(0);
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

  // Enter / exit lifecycle for mobile navigation drawer
  useEffect(() => {
    if (mobileOpen) {
      setMobileRendered(true);
      setMobileClosing(false);
      setDrawerDragX(0);
      setDrawerDismissedByDrag(false);
      return;
    }
    if (!mobileRendered) return;
    if (prefersReducedMotion()) {
      setMobileRendered(false);
      setMobileClosing(false);
      setDrawerDragX(0);
      setDrawerDismissedByDrag(false);
      menuButtonRef.current?.focus({ preventScroll: true });
      return;
    }
    setMobileClosing(true);
    const timer = window.setTimeout(() => {
      setMobileRendered(false);
      setMobileClosing(false);
      setDrawerDragX(0);
      setDrawerDismissedByDrag(false);
      menuButtonRef.current?.focus({ preventScroll: true });
    }, 155);
    return () => window.clearTimeout(timer);
  }, [mobileOpen, mobileRendered]);

  useEffect(() => {
    if (!mobileOpen) return;
    const unlockScroll = lockBodyScroll();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMobileOpen(false);
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      unlockScroll();
    };
  }, [mobileOpen]);

  useEffect(() => {
    if (!mobileOpen || !mobileRendered) return;
    const frame = window.requestAnimationFrame(() => {
      drawerCloseRef.current?.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [mobileOpen, mobileRendered]);

  const refreshApprovalCount = useCallback(async () => {
    if (!session?.authenticated) return;
    try {
      const s = await gatewayApi.summary();
      setPendingApprovals(s.pendingApprovalCount);
    } catch {
      // Ignore transient errors in shell badge
    }
  }, [session?.authenticated]);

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
        void refreshApprovalCount();
      } else if (event.type === 'mail.received' && path !== '/mail') {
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

  // Direct 1:1 swipe-right to dismiss mobile drawer
  const onDrawerPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.pointerType === 'mouse' && event.button !== 0) return;
    if ((event.target as HTMLElement).closest('button, a')) return;
    dragStartXRef.current = event.clientX;
    dragStartTimeRef.current = performance.now();
    setDrawerDragging(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  };

  const onDrawerPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!drawerDragging || dragStartXRef.current === null) return;
    const dx = event.clientX - dragStartXRef.current;
    setDrawerDragX(dx < 0 ? Math.round(dx * 0.18) : dx);
  };

  const onDrawerPointerCancel = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!drawerDragging) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    setDrawerDragging(false);
    dragStartXRef.current = null;
    setDrawerDragX(0);
  };

  const onDrawerPointerEnd = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!drawerDragging) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    const elapsed = Math.max(1, performance.now() - dragStartTimeRef.current);
    const velocity = drawerDragX / elapsed;
    setDrawerDragging(false);
    dragStartXRef.current = null;
    if (drawerDragX > 84 || (drawerDragX > 32 && velocity > 0.45)) {
      setDrawerDismissedByDrag(true);
      setDrawerDragX(360);
      setMobileOpen(false);
    } else {
      setDrawerDragX(0);
    }
  };

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[248px_minmax(0,1fr)]">
      <aside className="hidden border-r border-white/[0.06] bg-ink-925/40 lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col lg:overflow-y-auto">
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
                className="pointer-events-none absolute left-0 right-0 top-0 rounded-lg bg-white/[0.065] shadow-[inset_2px_0_0_var(--color-brass-300)]"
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
                      ? 'font-medium text-mist-50'
                      : 'text-mist-400 hover:bg-white/[0.035] hover:text-mist-100',
                  )}
                >
                  <span
                    ref={registerNavItem(item.to)}
                    className="pointer-events-none absolute inset-0"
                    aria-hidden="true"
                  />
                  <item.icon
                    className={cn(
                      'h-[17px] w-[17px] transition-colors duration-150',
                      active ? 'text-brass-300' : 'text-mist-500 group-hover:text-mist-300',
                    )}
                  />
                  {t(item.labelKey)}
                  {item.to === '/mail' && newMailCount > 0 ? (
                    <span className="ml-auto animate-pop rounded-full bg-mint-400/20 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-mint-300 tabular-nums">
                      <AnimatedNumber value={newMailCount} />
                    </span>
                  ) : null}
                  {item.to === '/gateway' && pendingApprovals > 0 ? (
                    <span className="ml-auto animate-pop rounded-full bg-brass-300 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-ink-950 tabular-nums">
                      <AnimatedNumber value={pendingApprovals} />
                    </span>
                  ) : null}
                </Link>
              );
            })}
          </div>
        </nav>

        <div className="border-t border-white/[0.06] p-3">
          <div className="mb-2 flex items-center justify-between px-1">
            <span className="text-[11px] text-mist-500">{t('shell.appearance')}</span>
            <ThemeControl />
          </div>
          <div className="mb-2.5 flex items-center justify-between px-1">
            <span className="text-[11px] text-mist-500">{t('shell.language')}</span>
            <LanguageControl placement="up" />
          </div>
          <div className="rounded-xl border border-white/[0.07] bg-white/[0.025] p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11px] uppercase tracking-[0.16em] text-mist-500">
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
                  className="rounded-md px-1.5 py-0.5 text-xs text-mist-400 transition-[color,background-color,transform] duration-150 hover:bg-white/[0.06] hover:text-mist-50 active:scale-95"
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
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-white/10 bg-ink-800 text-[10px] font-semibold text-mist-300">
              {session?.owner?.email?.slice(0, 2).toUpperCase() ?? 'CL'}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-xs text-mist-200">
                {session?.owner?.email ?? t('shell.ownerFallback')}
              </div>
              <div className="truncate font-mono text-[10px] text-mist-600">
                {session?.setup.domain ?? t('shell.noDomain')}
              </div>
            </div>
            <button
              type="button"
              onClick={logout}
              className="rounded-md p-1.5 text-mist-500 transition-[background-color,color,transform] duration-150 hover:bg-white/[0.06] hover:text-coral-300 active:scale-90"
              aria-label={t('shell.signOut')}
              title={t('shell.signOut')}
            >
              <LogOutIcon className="h-4 w-4" />
            </button>
          </div>
          <div className="mt-2 px-1 pb-1 text-[10px] text-mist-600">
            {t('shell.versionLine', { version: CLAVIS_VERSION })}
          </div>
        </div>
      </aside>

      <div className="min-w-0">
        <header className="sticky top-0 z-30 flex items-center justify-between border-b border-white/[0.06] bg-ink-950/92 px-4 py-3 backdrop-blur-xl lg:hidden">
          <Link to="/" aria-label={t('nav.overviewAria')}>
            <Wordmark compact />
          </Link>
          <div className="flex items-center gap-1.5">
            <LanguageControl compact />
            <ThemeControl compact />
            {unlocked ? (
              <button
                type="button"
                onClick={handleLock}
                className="interactive-lift inline-flex h-8 items-center gap-1 rounded-full border border-mint-400/25 bg-mint-400/10 px-2.5 text-[11px] font-medium text-mint-300"
                title={t('shell.clickToLock')}
              >
                <UnlockIcon className="h-3 w-3" />
                {t('shell.unlocked')}
              </button>
            ) : (
              <Link
                to="/vault"
                className="interactive-lift inline-flex h-8 items-center gap-1 rounded-full border border-white/10 bg-white/[0.04] px-2.5 text-[11px] font-medium text-mist-300"
                title={t('shell.openVaultToUnlock')}
              >
                <LockIcon className="h-3 w-3" />
                {t('shell.locked')}
              </Link>
            )}
            <button
              ref={menuButtonRef}
              type="button"
              onClick={() => setMobileOpen(true)}
              className="interactive-lift relative flex h-8 w-8 items-center justify-center rounded-lg border border-white/10 text-mist-300 hover:border-white/20 hover:text-mist-50"
              aria-label={t('nav.openNavAria')}
              aria-expanded={mobileOpen}
            >
              <MenuIcon className="h-4 w-4" />
              {pendingApprovals > 0 || newMailCount > 0 ? (
                <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-brass-300 ring-2 ring-ink-950" />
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
                'clavis-backdrop absolute inset-0 bg-black/70 backdrop-blur-[3px]',
                mobileClosing ? 'animate-fade-out' : 'animate-fade',
              )}
              style={
                !mobileClosing && drawerDragX > 0
                  ? { opacity: Math.max(0.2, 1 - drawerDragX / 280) }
                  : undefined
              }
              onClick={() => setMobileOpen(false)}
              aria-hidden="true"
            />
            <div
              role="dialog"
              aria-modal="true"
              aria-label={t('nav.mainAria')}
              onPointerDown={onDrawerPointerDown}
              onPointerMove={onDrawerPointerMove}
              onPointerUp={onDrawerPointerEnd}
              onPointerCancel={onDrawerPointerCancel}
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
                'absolute right-3 top-3 w-[min(86vw,320px)] rounded-2xl border border-white/10 bg-ink-900 p-4 shadow-2xl',
                drawerDismissedByDrag
                  ? ''
                  : mobileClosing
                    ? 'animate-drawer-out'
                    : 'animate-drawer-in',
              )}
            >
              <div className="mb-4 flex items-center justify-between">
                <LogoMark />
                <button
                  ref={drawerCloseRef}
                  type="button"
                  onClick={() => setMobileOpen(false)}
                  className="rounded-md p-1.5 text-mist-400 transition-[background-color,color,transform] duration-150 hover:bg-white/[0.06] hover:text-mist-50 active:scale-90"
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
                          ? 'bg-white/[0.065] font-medium text-mist-50 shadow-[inset_2px_0_0_var(--color-brass-300)]'
                          : 'text-mist-300 hover:bg-white/[0.04]',
                      )}
                    >
                      <item.icon className={cn('h-4 w-4', active ? 'text-brass-300' : 'text-mist-400')} />
                      {t(item.labelKey)}
                      {item.to === '/mail' && newMailCount > 0 ? (
                        <span className="ml-auto rounded-full bg-mint-400/20 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-mint-300 tabular-nums">
                          {newMailCount}
                        </span>
                      ) : null}
                      {item.to === '/gateway' && pendingApprovals > 0 ? (
                        <span className="ml-auto rounded-full bg-brass-300 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-ink-950 tabular-nums">
                          {pendingApprovals}
                        </span>
                      ) : null}
                    </Link>
                  );
                })}
              </nav>
              <div className="mt-4 space-y-2 border-t border-white/[0.06] pt-3">
                <div className="flex items-center justify-between px-1">
                  <span className="text-xs text-mist-400">{t('shell.appearance')}</span>
                  <ThemeControl />
                </div>
                <div className="flex items-center justify-between px-1">
                  <span className="text-xs text-mist-400">{t('shell.language')}</span>
                  <LanguageControl placement="up" />
                </div>
                <button
                  type="button"
                  onClick={logout}
                  className={buttonClass('secondary', 'sm', 'w-full')}
                >
                  <LogOutIcon className="h-4 w-4" />
                  {t('shell.signOut')}
                </button>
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
                    className={buttonClass('secondary', 'sm', 'shrink-0 border-amber-300/25 text-amber-100')}
                  >
                    {t('shell.resumeSetup')}
                  </Link>
                </div>
              </Callout>
            </div>
          ) : null}
          {children}
          <footer className="mt-12 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.05] pt-5 text-[11px] text-mist-600">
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
