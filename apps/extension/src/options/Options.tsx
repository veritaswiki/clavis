import { useCallback, useState } from 'react';
import { CLAVIS_VERSION } from '@clavis/shared/types';
import type { ExtensionStatus } from '../lib/messages';
import { errorMessage } from '../lib/messages-client';
import { useExtensionSession } from '../lib/use-extension-session';
import {
  BrandHeader,
  ConfirmUnpairBar,
  LanguageSelect,
  PairForm,
  VaultSection,
} from '../components/ExtensionShared';
import {
  CheckIcon,
  ChromeIcon,
  ExternalIcon,
  GlobeIcon,
  RefreshIcon,
  SettingsIcon,
  ShieldIcon,
} from '../components/Icons';

export function Options() {
  const [permission, setPermission] = useState<boolean | null>(null);

  const onRefreshExtra = useCallback(async (next: ExtensionStatus) => {
    if (next.apiBaseUrl && typeof chrome.permissions?.contains === 'function') {
      setPermission(await chrome.permissions.contains({ origins: [`${next.apiBaseUrl}/*`] }));
    } else {
      setPermission(null);
    }
  }, []);

  const session = useExtensionSession({ onRefreshExtra, notices: true });
  const { status, t } = session;

  const grantPermission = async () => {
    if (!status?.apiBaseUrl) return;
    session.setBusy(true);
    try {
      const granted = await chrome.permissions.request({
        origins: [`${status.apiBaseUrl}/*`],
      });
      setPermission(granted);
      if (!granted) session.setError(t('options.hostDenied'));
      else session.setNotice(t('options.hostGrantedNotice'));
    } catch (cause) {
      session.setError(errorMessage(cause));
    } finally {
      session.setBusy(false);
    }
  };

  return (
    <div className="page enter">
      <header style={{ marginBottom: 28 }}>
        <BrandHeader
          iconSize={22}
          tagline={t('brand.tagline')}
          right={
            <>
              <span className={`badge ${status?.paired ? 'badge-green' : ''}`}>
                <span className={`status-dot ${status?.paired ? '' : 'off'}`} />
                {status?.paired ? t('common.paired') : t('common.notPaired')}
              </span>
              <button
                className="icon-btn"
                onClick={() => void session.refresh()}
                aria-label={t('options.refreshAria')}
              >
                <RefreshIcon width={14} height={14} />
              </button>
            </>
          }
        />
      </header>

      <div className="stack-lg">
        <div>
          <div className="tiny faint" style={{ letterSpacing: '0.18em', textTransform: 'uppercase' }}>
            {t('options.eyebrow')}
          </div>
          <h1
            style={{
              margin: '6px 0 0',
              fontFamily: 'var(--font-display)',
              fontSize: 38,
              fontWeight: 400,
              color: 'var(--mist-50)',
              letterSpacing: '-0.02em',
            }}
          >
            {t('options.heroTitle')}
          </h1>
          <p className="muted" style={{ maxWidth: 620, marginTop: 8, lineHeight: 1.6 }}>
            {t('options.heroDesc')}
          </p>
        </div>

        <div role="status" aria-live="polite" aria-atomic="true">
          {session.notice ? <div className="alert alert-success enter">{session.notice}</div> : null}
        </div>
        {session.error ? (
          <div className="alert alert-danger nudge" role="alert" aria-live="assertive">
            {session.error}
          </div>
        ) : null}

        <LanguageSelect
          value={session.localePreference}
          disabled={session.busy}
          t={t}
          onChange={(next) => void session.setLocale(next)}
        />

        {session.loading ? (
          <div className="card center">
            <div className="spinner" style={{ margin: '0 auto' }} />
          </div>
        ) : !status?.paired ? (
          <div className="page-grid">
            <PairForm
              apiBaseUrl={session.apiBaseUrl}
              code={session.code}
              label={session.label}
              busy={session.busy}
              submitLabel={t('pair.submitOptions')}
              showUrlHint
              subtitle={t('pair.subtitleOptions')}
              t={t}
              onSmartPairInput={session.handleSmartPairInput}
              onLabelChange={session.setLabel}
              onSubmit={session.pair}
            />
            <div className="stack">
              <div className="card">
                <div className="row">
                  <ShieldIcon width={16} height={16} style={{ color: 'var(--brass-300)' }} />
                  <span className="small" style={{ color: 'var(--mist-100)' }}>
                    {t('options.safeTitle')}
                  </span>
                </div>
                <div className="stack" style={{ marginTop: 10 }}>
                  <div className="tiny muted">
                    <strong style={{ color: 'var(--mist-200)' }}>
                      {t('options.safeOriginTitle')}
                    </strong>{' '}
                    {t('options.safeOriginDesc')}
                  </div>
                  <div className="tiny muted">
                    <strong style={{ color: 'var(--mist-200)' }}>
                      {t('options.safeClicksTitle')}
                    </strong>{' '}
                    {t('options.safeClicksDesc')}
                  </div>
                  <div className="tiny muted">
                    <strong style={{ color: 'var(--mist-200)' }}>
                      {t('options.safeVaultTitle')}
                    </strong>{' '}
                    {t('options.safeVaultDesc')}
                  </div>
                </div>
              </div>
              <div className="alert alert-info">{t('pair.hintOptions')}</div>
            </div>
          </div>
        ) : (
          <div className="page-grid">
            <div className="stack">
              <div className="card">
                <div className="row-between">
                  <div className="row">
                    <div className="mark" style={{ width: 36, height: 36, borderRadius: 11 }}>
                      <ChromeIcon width={17} height={17} />
                    </div>
                    <div className="grow" style={{ minWidth: 0 }}>
                      <div className="card-title" style={{ fontSize: 20 }}>
                        {t('common.paired')}
                      </div>
                      <div
                        className="tiny faint mono truncate"
                        title={status.apiBaseUrl ?? undefined}
                      >
                        {status.apiBaseUrl}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`badge ${status.realtimeConnected ? 'badge-green' : 'badge-amber'}`}
                  >
                    <span className={`status-dot ${status.realtimeConnected ? '' : 'off'}`} />
                    {status.realtimeConnected
                      ? t('options.realtimeLive')
                      : t('options.realtimeOffline')}
                  </span>
                </div>
                <div className="stat-grid" style={{ marginTop: 14 }}>
                  <div className="stat">
                    <div className="stat-label">{t('options.owner')}</div>
                    <div
                      className="stat-value truncate"
                      style={{ fontSize: 13, fontFamily: 'var(--font-mono)' }}
                      title={status.ownerEmail ?? undefined}
                    >
                      {status.ownerEmail}
                    </div>
                  </div>
                  <div className="stat">
                    <div className="stat-label">{t('options.device')}</div>
                    <div
                      className="stat-value truncate"
                      style={{ fontSize: 13, fontFamily: 'var(--font-mono)' }}
                      title={status.label ?? undefined}
                    >
                      {status.label}
                    </div>
                  </div>
                </div>
                {permission === false ? (
                  <div className="alert alert-warning" style={{ marginTop: 12 }}>
                    {t('options.hostMissing')}
                    <button
                      className="btn btn-secondary btn-sm"
                      style={{ marginTop: 8 }}
                      onClick={() => void grantPermission()}
                      disabled={session.busy}
                    >
                      {t('options.grantHost')}
                    </button>
                  </div>
                ) : permission ? (
                  <div className="row tiny" style={{ marginTop: 12, color: 'var(--mint-300)' }}>
                    <CheckIcon width={12} height={12} />
                    {t('options.hostGranted', { origin: status.apiBaseUrl ?? '' })}
                  </div>
                ) : null}
                {session.confirmUnpair ? (
                  <ConfirmUnpairBar
                    prompt={t('options.unpairPrompt')}
                    confirmLabel={t('options.confirmUnpair')}
                    busy={session.busy}
                    marginTop={14}
                    t={t}
                    onCancel={() => session.setConfirmUnpair(false)}
                    onConfirm={() => void session.unpair()}
                  />
                ) : (
                  <div className="row" style={{ marginTop: 14 }}>
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() => session.openConsole('/')}
                    >
                      <ExternalIcon width={13} height={13} />
                      {t('options.openConsole')}
                    </button>
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() => session.openConsole('/pair')}
                    >
                      <SettingsIcon width={13} height={13} />
                      {t('options.pairingPage')}
                    </button>
                    <button
                      className="btn btn-ghost btn-sm"
                      onClick={() => session.setConfirmUnpair(true)}
                      disabled={session.busy}
                    >
                      {t('common.unpair')}
                    </button>
                  </div>
                )}
              </div>

              <VaultSection
                status={status}
                passphrase={session.passphrase}
                busy={session.busy}
                variant="options"
                t={t}
                onPassphraseChange={session.setPassphrase}
                onUnlock={session.unlock}
                onLock={() => void session.lock()}
                onToggleCopilot={() => void session.toggleCopilot()}
              />
            </div>

            <div className="stack">
              <div className="card">
                <div className="row">
                  <GlobeIcon width={15} height={15} style={{ color: 'var(--brass-300)' }} />
                  <span className="small" style={{ color: 'var(--mist-100)' }}>
                    {t('options.whereTitle')}
                  </span>
                </div>
                <p className="tiny muted" style={{ lineHeight: 1.6, marginTop: 8 }}>
                  {t('options.whereDesc')}
                </p>
                <div className="divider" style={{ margin: '10px 0' }} />
                <div className="row-between tiny faint">
                  <span>{t('options.version')}</span>
                  <span className="mono">{CLAVIS_VERSION}</span>
                </div>
                <div className="row-between tiny faint" style={{ marginTop: 4 }}>
                  <span>{t('options.manifest')}</span>
                  <span className="mono">MV3</span>
                </div>
              </div>
              <div className="alert alert-info">{t('options.revokeHint')}</div>
            </div>
          </div>
        )}

        <footer
          className="row-between tiny faint"
          style={{ borderTop: '1px solid var(--border-soft)', paddingTop: 16 }}
        >
          <span>{t('options.footerBrand')}</span>
          <span className="row">
            <ShieldIcon width={12} height={12} /> {t('options.noAnalytics')}
          </span>
        </footer>
      </div>
    </div>
  );
}
