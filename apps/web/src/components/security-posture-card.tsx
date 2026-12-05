import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { errorMessage } from '@clavis/shared/format';
import type { AuditLedgerChainStatusDTO, SecurityPostureDTO } from '@clavis/shared/types';
import { api } from '../lib/api';
import {
  truncateMiddle,
  verifyAuditLedgerClient,
  type ClientAuditVerificationResult,
} from '../lib/audit-verifier';
import { formatCount, formatDateTime } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useHitstop, useImpactFrame } from '../lib/interaction-craft';
import { useLocalQueueStatus } from '../lib/local-store';
import { useRealtimeStatus } from '../lib/realtime';
import { useToast } from '../lib/toast';
import { CheckIcon, RefreshIcon, ShieldAlertIcon, ShieldIcon } from './icons';
import {
  Badge,
  Button,
  Callout,
  Card,
  DisclosureSection,
  KeyValueRow,
  SkeletonRow,
  cn,
  type BadgeTone,
} from './ui';

function formatDurationCompact(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '0m';
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds >= 3600) {
    const hours = Math.floor(seconds / 3600);
    const mins = Math.round((seconds % 3600) / 60);
    return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
  }
  return `${Math.max(1, Math.round(seconds / 60))}m`;
}

function formatAlgorithmDisplay(algorithm: string): string {
  return algorithm.replace(/\+/g, ' + ');
}

function formatVaultKdfLabel(kdf: string | null): string {
  if (!kdf) return 'Argon2id';
  if (/argon2id/i.test(kdf)) return 'Argon2id';
  return kdf;
}

export interface SecurityPostureCardProps {
  onAuditChange?: () => void;
  initialPosture?: SecurityPostureDTO | null;
  initialVerification?: ClientAuditVerificationResult | null;
}

export function SecurityPostureCard({
  onAuditChange,
  initialPosture = null,
  initialVerification = null,
}: SecurityPostureCardProps) {
  const { locale, t, tp } = useI18n();
  const toast = useToast();
  const hitstop = useHitstop(45);
  const verifyImpact = useImpactFrame(110);
  const queueStatus = useLocalQueueStatus();
  const realtimeStatus = useRealtimeStatus();
  const [posture, setPosture] = useState<SecurityPostureDTO | null>(initialPosture);
  const [loading, setLoading] = useState(initialPosture === null);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [diagOpen, setDiagOpen] = useState(false);
  const [verification, setVerification] = useState<ClientAuditVerificationResult | null>(
    initialVerification,
  );
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const loadPosture = useCallback(async (opts: { showSpinner?: boolean } = {}) => {
    if (opts.showSpinner) setRefreshing(true);
    try {
      const data = await api.securityPosture();
      setPosture(data);
      setLoadError(null);
    } catch (error) {
      setLoadError(errorMessage(error));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (initialPosture === null) {
      void loadPosture();
    }
  }, [initialPosture, loadPosture]);

  const handleVerifyLedger = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const result = await hitstop.execute(() => verifyAuditLedgerClient());
      setVerification(result);
      verifyImpact.trigger();
      toast.push(
        result.overallVerified ? t('secPosture.verifyToastPass') : t('secPosture.verifyToastFail'),
        result.overallVerified ? 'success' : 'error',
      );
      onAuditChange?.();
    } catch (error) {
      const message = errorMessage(error);
      setVerifyError(message);
      toast.push(message, 'error');
    } finally {
      setVerifying(false);
    }
  };

  const hasWarnCheck = posture?.checks.some((check) => check.status === 'warn') ?? false;
  const isArgon2id = posture ? /argon2id/i.test(posture.crypto.vaultKdf ?? 'argon2id') : true;
  const totalChained = posture
    ? posture.audit.accountChainedEntries + posture.audit.gatewayChainedEntries
    : 0;

  const kekValue = !posture
    ? ''
    : posture.crypto.kekMode === 'external'
      ? posture.crypto.kekVersion === 'v2-hkdf-sha512'
        ? t('secPosture.kekExternalV2')
        : t('secPosture.kekExternalV1')
      : posture.crypto.kekMode === 'managed'
        ? t('secPosture.kekManaged')
        : t('secPosture.kekDevFallback');

  const kekBadge: { label: string; tone: BadgeTone } = !posture
    ? { label: '', tone: 'neutral' }
    : posture.crypto.kekMode === 'external'
      ? posture.crypto.kekRotationReady
        ? { label: t('secPosture.badgeRotationReady'), tone: 'green' }
        : { label: t('secPosture.badgeExternal'), tone: 'green' }
      : posture.crypto.kekMode === 'managed'
        ? { label: t('secPosture.badgeManaged'), tone: 'blue' }
        : { label: t('secPosture.badgeDevFallback'), tone: 'amber' };

  const kekDetail = !posture
    ? ''
    : posture.crypto.kekMode === 'external'
      ? posture.crypto.kekRotationReady
        ? t('secPosture.kekRotationActive')
        : t('secPosture.kekRotationSingle')
      : t('secPosture.kekManagedDetail');

  const transportProtocol = posture
    ? posture.tls.protocol ?? (posture.tls.https ? 'HTTPS' : 'HTTP')
    : '';
  const transportValue = posture
    ? `${transportProtocol} · ${
        posture.tls.pqEdgeSupported
          ? t('secPosture.transportEdgePq')
          : t('secPosture.transportEdgeStandard')
      }`
    : '';

  return (
    <Card className="p-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 sm:flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <ShieldIcon className="h-4 w-4 shrink-0 text-brass-300" />
            <h2 className="font-display text-xl text-fg-primary">{t('secPosture.title')}</h2>
            {posture ? (
              <Badge tone={hasWarnCheck ? 'amber' : 'green'}>
                {hasWarnCheck ? (
                  <ShieldAlertIcon className="h-3 w-3" />
                ) : (
                  <CheckIcon className="h-3 w-3" />
                )}
                {hasWarnCheck ? t('secPosture.statusAttention') : t('secPosture.statusHardened')}
              </Badge>
            ) : null}
          </div>
          <p className="mt-1 text-xs leading-relaxed text-fg-subtle">{t('secPosture.desc')}</p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => void loadPosture({ showSpinner: true })}
            disabled={refreshing || loading}
          >
            <RefreshIcon className={cn('h-3.5 w-3.5', refreshing && 'animate-spin')} />
            {t('common.refresh')}
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            loading={verifying}
            {...verifyImpact.dataAttr}
            className={verifyImpact.className}
            onClick={() => void handleVerifyLedger()}
          >
            {!verifying ? <ShieldIcon className="h-3.5 w-3.5 text-brass-300" /> : null}
            {verifying ? t('secPosture.verifyingBtn') : t('secPosture.verifyBtn')}
          </Button>
        </div>
      </div>

      {loading ? (
        <div className="mt-4 space-y-3">
          <SkeletonRow />
          <SkeletonRow />
        </div>
      ) : loadError && !posture ? (
        <Callout tone="warning" title={t('secPosture.unavailableTitle')} className="mt-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs">{loadError}</span>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => void loadPosture({ showSpinner: true })}
            >
              {t('secPosture.retryBtn')}
            </Button>
          </div>
        </Callout>
      ) : posture ? (
        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <PostureMetricTile
            label={t('secPosture.tilePqKem')}
            badge={<Badge tone="violet">NIST FIPS 203</Badge>}
            value={formatAlgorithmDisplay(posture.crypto.pqKemAlgorithm)}
            detail={t('secPosture.tilePqKemDetail')}
          />

          <PostureMetricTile
            label={t('secPosture.tilePqSig')}
            badge={
              <Badge tone={posture.audit.hybridSigningReady ? 'green' : 'amber'}>
                {posture.audit.hybridSigningReady
                  ? t('secPosture.badgeActive')
                  : t('secPosture.badgePending')}
              </Badge>
            }
            value={formatAlgorithmDisplay(posture.crypto.pqSigAlgorithm)}
            detail={t('secPosture.tilePqSigDetail', {
              count: formatCount(totalChained, locale),
            })}
          />

          <PostureMetricTile
            label={t('secPosture.tileVault')}
            badge={
              <Badge tone={isArgon2id ? 'green' : 'amber'}>
                {isArgon2id ? t('secPosture.badgePqStrong') : t('secPosture.badgeUpgradeable')}
              </Badge>
            }
            value={`${formatVaultKdfLabel(posture.crypto.vaultKdf)} + ${posture.crypto.symmetricCipher}`}
            detail={t('secPosture.tileVaultDetail')}
          />

          <PostureMetricTile
            label={t('secPosture.tileKek')}
            badge={<Badge tone={kekBadge.tone}>{kekBadge.label}</Badge>}
            value={kekValue}
            detail={kekDetail}
          />

          <PostureMetricTile
            label={t('secPosture.tileSession')}
            badge={
              <Badge tone={posture.auth.hostCookiePrefix ? 'green' : 'amber'}>
                {posture.auth.hostCookiePrefix ? '__Host-' : t('secPosture.badgeHttpLocal')}
              </Badge>
            }
            value={t('secPosture.sessionTimeoutValue', {
              idle: formatDurationCompact(posture.auth.idleTimeoutSeconds),
              absolute: formatDurationCompact(posture.auth.absoluteTimeoutSeconds),
            })}
            detail={t('secPosture.sessionDetail', {
              sessions: formatCount(posture.auth.activeSessions, locale),
              passkeys: formatCount(posture.auth.passkeyCount, locale),
            })}
          />

          <PostureMetricTile
            label={t('secPosture.tileTransport')}
            badge={
              <Badge tone={posture.tls.https && posture.crypto.vapidEncrypted ? 'green' : 'amber'}>
                {posture.tls.https && posture.crypto.vapidEncrypted
                  ? t('secPosture.badgeProtected')
                  : t('secPosture.badgeReview')}
              </Badge>
            }
            value={transportValue}
            detail={
              posture.crypto.vapidEncrypted
                ? t('secPosture.transportVapidEncrypted')
                : t('secPosture.transportVapidUnconfigured')
            }
          />
        </div>
      ) : null}

      {verifyError ? (
        <Callout tone="danger" title={t('secPosture.verifyErrorTitle')} className="mt-4">
          <span className="text-xs">{verifyError}</span>
        </Callout>
      ) : null}

      {verification ? (
        <VerificationBanner verification={verification} locale={locale} />
      ) : null}

      {posture ? (
        <DisclosureSection
          open={diagOpen}
          onToggle={() => setDiagOpen((prev) => !prev)}
          className="mt-4 rounded-xl border border-edge-subtle bg-surface-subtle"
          buttonClassName="px-3.5 py-2.5 text-xs font-medium text-fg-secondary hover:text-fg-primary"
          bodyClassName="space-y-2 border-t border-edge-subtle px-3.5 py-3 text-xs"
          header={
            <div className="flex flex-wrap items-center gap-2">
              <span>{t('secPosture.advancedDiagTitle')}</span>
              <Badge tone="violet">{t('secPosture.advancedDiagBadge')}</Badge>
              <Badge tone="neutral" className="tabular-nums">
                {tp('entries', totalChained)}
              </Badge>
            </div>
          }
        >
          <KeyValueRow
            label={t('secPosture.cnsaSuiteLabel')}
            value="ML-DSA-65 (v1) · ML-DSA-87 (CNSA 2.0)"
            mono
          />
          <KeyValueRow
            label={t('secPosture.localCacheLabel')}
            value={
              !queueStatus.online
                ? t('secPosture.transportOffline')
                : realtimeStatus.status === 'polling'
                  ? `${t('secPosture.transportPolling')} · ${queueStatus.pendingCount}`
                  : `${t('secPosture.transportLive')} · ${queueStatus.pendingCount}`
            }
            mono
          />
        </DisclosureSection>
      ) : null}
    </Card>
  );
}

function PostureMetricTile({
  label,
  badge,
  value,
  detail,
}: {
  label: string;
  badge: ReactNode;
  value: string;
  detail: string;
}) {
  return (
    <div className="min-w-0 rounded-xl border border-edge-subtle bg-surface-subtle p-3.5">
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[11px] font-medium uppercase tracking-[0.12em] text-fg-subtle">
          {label}
        </span>
        {badge}
      </div>
      <div className="mt-1.5 truncate font-mono text-xs font-medium text-fg-primary tabular-nums">
        {value}
      </div>
      <p className="mt-1 text-[11px] leading-relaxed text-fg-muted tabular-nums">{detail}</p>
    </div>
  );
}

function VerificationBanner({
  verification,
  locale,
}: {
  verification: ClientAuditVerificationResult;
  locale: ReturnType<typeof useI18n>['locale'];
}) {
  const { t } = useI18n();
  const { dto, chainsOk, signatureVerified, checkpointMatchesLedgers, overallVerified } =
    verification;

  return (
    <div
      className={cn(
        'animate-panel-swap mt-4 rounded-xl border p-4',
        overallVerified
          ? 'border-mint-400/28 bg-mint-400/[0.06]'
          : 'border-coral-400/30 bg-coral-400/[0.07]',
      )}
    >
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex min-w-0 items-center gap-2">
          {overallVerified ? (
            <CheckIcon className="h-4 w-4 shrink-0 text-mint-300" />
          ) : (
            <ShieldAlertIcon className="h-4 w-4 shrink-0 text-coral-300" />
          )}
          <span className="text-sm font-medium text-fg-primary">
            {overallVerified ? t('secPosture.verifyPassTitle') : t('secPosture.verifyFailTitle')}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={chainsOk ? 'green' : 'red'}>
            {chainsOk ? t('secPosture.chainVerified') : t('secPosture.chainBroken')}
          </Badge>
          <Badge tone={signatureVerified ? 'green' : 'red'}>
            {signatureVerified
              ? t('secPosture.sigClientVerified')
              : t('secPosture.sigClientInvalid')}
          </Badge>
        </div>
      </div>

      {!checkpointMatchesLedgers ? (
        <p className="mt-2 text-xs text-coral-300">{t('secPosture.checkpointMismatch')}</p>
      ) : null}

      <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <LedgerStatusBox
          title={t('secPosture.accountLedger')}
          ledger={dto.accountLedger}
          locale={locale}
        />
        <LedgerStatusBox
          title={t('secPosture.gatewayLedger')}
          ledger={dto.gatewayLedger}
          locale={locale}
        />
      </div>

      <div className="mt-3 space-y-1.5 border-t border-edge-subtle pt-3 text-xs">
        <KeyValueRow
          label={t('secPosture.rowSigningKey')}
          value={truncateMiddle(dto.signature.keyId, 14, 6)}
          mono
          valueClassName="tabular-nums text-fg-secondary"
        />
        <KeyValueRow
          label={t('secPosture.rowCheckpointAt')}
          value={formatDateTime(dto.checkpoint.issuedAt, locale)}
          mono
          valueClassName="tabular-nums text-fg-secondary"
        />
      </div>
    </div>
  );
}

function LedgerStatusBox({
  title,
  ledger,
  locale,
}: {
  title: string;
  ledger: AuditLedgerChainStatusDTO;
  locale: ReturnType<typeof useI18n>['locale'];
}) {
  const { t } = useI18n();
  return (
    <div className="min-w-0 rounded-lg border border-edge-subtle bg-surface-panel px-3 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-fg-secondary">{title}</span>
        <Badge tone={ledger.ok ? 'green' : 'red'}>
          {ledger.ok
            ? t('secPosture.ledgerVerified')
            : t('secPosture.ledgerBrokenAt', { seq: ledger.brokenAtSeq ?? 0 })}
        </Badge>
      </div>
      <div className="mt-1 text-[11px] text-fg-muted tabular-nums">
        {t('secPosture.ledgerStats', {
          count: formatCount(ledger.chainedEntries, locale),
          seq: ledger.headSeq,
        })}
      </div>
      <div
        className="mt-1 truncate font-mono text-[10px] text-fg-subtle tabular-nums"
        title={ledger.headHash}
      >
        {t('secPosture.rowHeadHash')}: {truncateMiddle(ledger.headHash, 12, 8)}
      </div>
    </div>
  );
}
