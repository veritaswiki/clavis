import { useCallback, useEffect, useState } from 'react';
import { copyToClipboard } from '@clavis/shared/browser';
import type { ApprovalRequestDTO } from '@clavis/shared/gateway/types';
import { CLAVIS_VERSION, type IdentityLookupDTO } from '@clavis/shared/types';
import { statusLabelExt } from '../i18n/index';
import type { ExtensionStatus } from '../lib/messages';
import { ensureActiveTabContentScript } from '../lib/content-injector';
import { send } from '../lib/messages-client';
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
  CopyIcon,
  ExternalIcon,
  GlobeIcon,
  KeyIcon,
  SettingsIcon,
  ShieldIcon,
} from '../components/Icons';

export function Popup() {
  const [origin, setOrigin] = useState<string | null>(null);
  const [pairPageOrigin, setPairPageOrigin] = useState<string | null>(null);
  const [lookup, setLookup] = useState<IdentityLookupDTO | null>(null);
  const [copied, setCopied] = useState(false);
  const [pendingApprovals, setPendingApprovals] = useState<ApprovalRequestDTO[]>([]);

  const onRefreshExtra = useCallback(async (next: ExtensionStatus) => {
    if (next.paired) {
      send({ type: 'GATEWAY_LIST_APPROVALS' })
        .then((res) => setPendingApprovals(res.items ?? []))
        .catch(() => setPendingApprovals([]));
    } else {
      setPendingApprovals([]);
    }
    const tabs =
      typeof chrome.tabs?.query === 'function'
        ? await chrome.tabs.query({ active: true, currentWindow: true })
        : [];
    const tab = tabs[0];
    const url = tab?.url;
    if (url && /^https?:/.test(url)) {
      const parsedTab = new URL(url);
      setOrigin(parsedTab.origin);
      setPairPageOrigin(
        !next.paired && parsedTab.pathname.startsWith('/pair') ? parsedTab.origin : null,
      );
      if (next.paired) {
        void ensureActiveTabContentScript(tab);
        try {
          const result = await send({
            type: 'LOOKUP',
            origin: parsedTab.origin,
          });
          setLookup(result);
        } catch (cause) {
          setLookup(null);
          throw cause;
        }
      } else {
        setLookup(null);
      }
    } else {
      setOrigin(null);
      setPairPageOrigin(null);
      setLookup(null);
    }
  }, []);

  const session = useExtensionSession({ onRefreshExtra });
  const { t } = session;

  useEffect(() => {
    if (!session.status?.paired && pairPageOrigin) {
      session.setApiBaseUrl((prev) => prev || pairPageOrigin);
    }
  }, [session.status?.paired, pairPageOrigin, session.setApiBaseUrl]);

  const copyAlias = async () => {
    if (!lookup?.identity) return;
    try {
      await copyToClipboard(lookup.identity.alias);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Ignore transient clipboard denial if popup loses focus.
    }
  };

  if (session.loading) {
    return (
      <div
        className="popup center"
        style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}
      >
        <div className="stack enter" style={{ alignItems: 'center' }}>
          <div className="mark">
            <KeyIcon width={17} height={17} />
          </div>
          <div className="spinner" />
          <div className="tiny faint">{t('common.loadingKeyring')}</div>
        </div>
      </div>
    );
  }

  const { status } = session;

  return (
    <div className="popup stack enter">
      <BrandHeader
        iconSize={17}
        tagline={t('brand.tagline')}
        right={
          <>
            <span
              className={`status-dot ${status?.paired ? '' : 'off'}`}
              title={status?.paired ? t('common.paired') : t('common.notPaired')}
            />
            <button
              className="icon-btn"
              onClick={() => void chrome.runtime.openOptionsPage()}
              aria-label={t('common.options')}
            >
              <SettingsIcon width={14} height={14} />
            </button>
          </>
        }
      />

      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {copied ? t('popup.copiedAliasAria') : ''}
      </div>
      {session.error ? (
        <div className="alert alert-danger nudge" role="alert" aria-live="assertive">
          {session.error}
        </div>
      ) : null}

      {!status?.paired ? (
        <>
          <PairForm
            apiBaseUrl={session.apiBaseUrl}
            code={session.code}
            label={session.label}
            busy={session.busy}
            submitLabel={t('pair.submitPopup')}
            fullWidthButton
            subtitle={t('pair.subtitlePopup')}
            t={t}
            onSmartPairInput={session.handleSmartPairInput}
            onLabelChange={session.setLabel}
            onSubmit={session.pair}
          />
          <div className="alert alert-info">
            {t('pair.hintPopupPrefix')}
            <strong>{t('pair.hintPopupSection')}</strong>
            {t('pair.hintPopupSuffix')}
          </div>
          <div className="row-between" style={{ marginTop: 'auto', paddingTop: 4 }}>
            <span className="tiny faint">
              {t('popup.footerVersion', { version: CLAVIS_VERSION })}
            </span>
            <LanguageSelect
              compact
              value={session.localePreference}
              disabled={session.busy}
              t={t}
              onChange={(next) => void session.setLocale(next)}
            />
          </div>
        </>
      ) : (
        <>
          <div className="card">
            <div className="row-between">
              <div className="row grow" style={{ minWidth: 0 }}>
                <div className="mark" style={{ width: 30, height: 30, borderRadius: 9, flexShrink: 0 }}>
                  <ChromeIcon width={15} height={15} />
                </div>
                <div className="grow" style={{ minWidth: 0 }}>
                  <div
                    className="small truncate"
                    style={{ color: 'var(--mist-100)' }}
                    title={status.ownerEmail ?? undefined}
                  >
                    {status.ownerEmail}
                  </div>
                  <div
                    className="tiny faint mono truncate"
                    title={status.apiBaseUrl ?? undefined}
                  >
                    {status.apiBaseUrl}
                  </div>
                </div>
              </div>
              <span className={`badge ${status.realtimeConnected ? 'badge-green' : 'badge-amber'}`}>
                <span className={`status-dot ${status.realtimeConnected ? '' : 'off'}`} />
                {status.realtimeConnected ? t('popup.live') : t('popup.offline')}
              </span>
            </div>
          </div>

          <VaultSection
            status={status}
            passphrase={session.passphrase}
            busy={session.busy}
            variant="popup"
            t={t}
            onPassphraseChange={session.setPassphrase}
            onUnlock={session.unlock}
            onLock={() => void session.lock()}
            onToggleCopilot={() => void session.toggleCopilot()}
          />

          <div className="card">
            <div className="row-between">
              <div className="row">
                <GlobeIcon width={15} height={15} style={{ color: 'var(--brass-300)' }} />
                <div className="small" style={{ color: 'var(--mist-100)' }}>
                  {t('popup.thisPage')}
                </div>
              </div>
              {origin ? (
                <span
                  className="badge truncate"
                  style={{ maxWidth: 185 }}
                  title={new URL(origin).hostname}
                >
                  {new URL(origin).hostname}
                </span>
              ) : null}
            </div>
            {!origin ? (
              <div className="tiny faint" style={{ marginTop: 8 }}>
                {t('popup.openWebsiteHint')}
              </div>
            ) : lookup?.identity ? (
              <>
                <div className="row" style={{ marginTop: 9 }}>
                  <span
                    className={`badge ${lookup.match === 'exact' ? 'badge-green' : 'badge-amber'}`}
                  >
                    {lookup.match === 'exact' ? (
                      <CheckIcon width={10} height={10} />
                    ) : (
                      <ShieldIcon width={10} height={10} />
                    )}
                    {lookup.match === 'exact'
                      ? t('popup.exactOrigin')
                      : t('popup.siblingSubdomain')}
                  </span>
                  <span
                    className={`badge ${lookup.identity.status === 'active' ? 'badge-green' : 'badge-amber'}`}
                  >
                    {statusLabelExt(session.locale, lookup.identity.status)}
                  </span>
                </div>
                <div
                  className="code-box"
                  style={{ marginTop: 8, display: 'flex', alignItems: 'center', gap: 8 }}
                >
                  <span className="grow truncate">{lookup.identity.alias}</span>
                  <button
                    className="icon-btn"
                    onClick={() => void copyAlias()}
                    aria-label={copied ? t('popup.copiedAliasAria') : t('popup.copyAliasAria')}
                    style={copied ? { color: 'var(--mint-400)' } : undefined}
                  >
                    {copied ? (
                      <CheckIcon width={13} height={13} />
                    ) : (
                      <CopyIcon width={13} height={13} />
                    )}
                  </button>
                </div>
                {lookup.match === 'registrable' ? (
                  <div className="alert alert-warning" style={{ marginTop: 8 }}>
                    {t('popup.siblingWarning')}
                  </div>
                ) : null}
              </>
            ) : (
              <div className="tiny faint" style={{ marginTop: 8 }}>
                {t('popup.noAliasYet')}
              </div>
            )}
          </div>

          {pendingApprovals.length > 0 ? (
            <div className="card enter" style={{ borderColor: 'rgba(221, 175, 94, 0.4)' }}>
              <div className="row-between">
                <span className="badge badge-amber">{t('popup.approvalNeeded')}</span>
                <span className="tiny faint">
                  {t('popup.pendingCount', { count: pendingApprovals.length })}
                </span>
              </div>
              <div className="small" style={{ color: 'var(--mist-100)', marginTop: 8 }}>
                {pendingApprovals[0]!.agentName} · {pendingApprovals[0]!.service}
              </div>
              <div className="tiny faint" style={{ marginTop: 2 }}>
                {pendingApprovals[0]!.scopeSummary}
              </div>
              <button
                className="btn btn-primary btn-sm"
                style={{ width: '100%', marginTop: 9 }}
                onClick={() => session.openConsole('/gateway')}
              >
                <ShieldIcon width={13} height={13} />
                {t('popup.reviewApprove')}
              </button>
            </div>
          ) : null}

          <div className="row" style={{ gap: 6 }}>
            <button
              className="btn btn-secondary btn-sm grow"
              onClick={() => session.openConsole('/gateway')}
            >
              <KeyIcon width={13} height={13} />
              {t('popup.aiGateway')}
            </button>
            <button
              className="btn btn-secondary btn-sm"
              onClick={() => session.openConsole('/pair')}
            >
              <ChromeIcon width={13} height={13} />
              {t('popup.pairing')}
            </button>
            <button className="btn btn-ghost btn-sm" onClick={() => session.openConsole('/')}>
              <ExternalIcon width={13} height={13} />
              {t('popup.console')}
            </button>
          </div>

          {session.confirmUnpair ? (
            <ConfirmUnpairBar
              prompt={t('popup.unpairPrompt')}
              confirmLabel={t('common.unpair')}
              busy={session.busy}
              t={t}
              onCancel={() => session.setConfirmUnpair(false)}
              onConfirm={() => void session.unpair()}
            />
          ) : (
            <div className="row-between" style={{ marginTop: 'auto', paddingTop: 4 }}>
              <LanguageSelect
                compact
                value={session.localePreference}
                disabled={session.busy}
                t={t}
                onChange={(next) => void session.setLocale(next)}
              />
              <button
                className="btn btn-ghost btn-sm"
                onClick={() => session.setConfirmUnpair(true)}
              >
                {t('common.unpair')}
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
