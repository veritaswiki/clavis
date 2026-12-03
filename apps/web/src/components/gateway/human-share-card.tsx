import { useState, type FormEvent } from 'react';
import { encryptSymmetricShare, errorMessage, type SecretShareDTO } from '@clavis/shared';
import { formatRelative as relativeTime } from '../../lib/format';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import { CopyButton } from '../clavis-widgets';
import { ShareIcon } from '../icons';
import { Button, Callout, Card, Field, Input, Select, Textarea } from '../ui';

export function HumanShareCard({
  shares,
  onRefresh,
}: {
  shares: ReadonlyArray<SecretShareDTO>;
  onRefresh: () => Promise<void>;
}) {
  const { locale, t } = useI18n();
  const toast = useToast();

  const [shareLabel, setShareLabel] = useState('');
  const [shareSecret, setShareSecret] = useState('');
  const [burnAfterReading, setBurnAfterReading] = useState(true);
  const [expiresInHours, setExpiresInHours] = useState(24);
  const [creatingShare, setCreatingShare] = useState(false);
  const [createdShareUrl, setCreatedShareUrl] = useState<string | null>(null);

  const handleCreateShare = async (e: FormEvent) => {
    e.preventDefault();
    if (!shareLabel.trim() || !shareSecret.trim()) return;
    setCreatingShare(true);
    try {
      const encrypted = await encryptSymmetricShare(shareSecret, shareLabel.trim());
      const created = await gatewayApi.createShare({
        label: shareLabel.trim(),
        cryptoVersion: encrypted.cryptoVersion,
        envelope: encrypted.envelope,
        burnAfterReading,
        maxViews: burnAfterReading ? 1 : 5,
        expiresInHours,
      });
      const url = `${window.location.origin}/share/${created.id}#key=${encodeURIComponent(encrypted.fragmentKey)}`;
      setCreatedShareUrl(url);
      setShareLabel('');
      setShareSecret('');
      toast.push(t('gwShare.toastShareCreated'), 'success');
      await onRefresh();
    } catch (err) {
      toast.push(errorMessage(err, t('gwShare.errShareCreate')), 'error');
    } finally {
      setCreatingShare(false);
    }
  };

  const handleRevokeShare = async (id: string) => {
    try {
      await gatewayApi.revokeShare(id);
      toast.push(t('gwShare.toastShareRevoked'), 'success');
      await onRefresh();
    } catch (err) {
      toast.push(errorMessage(err, t('gwShare.errShareRevoke')), 'error');
    }
  };

  return (
    <Card className="p-5 sm:p-6">
      <div className="flex items-start gap-3">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-sky-400/25 bg-sky-400/10 text-sky-300">
          <ShareIcon className="h-4 w-4" />
        </div>
        <div>
          <h2 className="font-display text-lg text-mist-50">{t('gwShare.humanTitle')}</h2>
          <p className="mt-1 text-xs leading-relaxed text-mist-400">
            {t('gwShare.humanDescPrefix')}
            <code className="font-mono">#key=</code>
            {t('gwShare.humanDescSuffix')}
          </p>
        </div>
      </div>

      <form onSubmit={handleCreateShare} className="mt-4 space-y-3">
        <Field label={t('gwShare.shareLabelField')}>
          <Input
            value={shareLabel}
            onChange={(e) => setShareLabel(e.target.value)}
            placeholder={t('gwShare.shareLabelPlaceholder')}
            required
          />
        </Field>
        <Field label={t('gwShare.secretField')}>
          <Textarea
            value={shareSecret}
            onChange={(e) => setShareSecret(e.target.value)}
            placeholder={t('gwShare.secretPlaceholder')}
            className="min-h-20 font-mono text-xs"
            required
          />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label={t('gwShare.expiresField')}>
            <Select
              value={String(expiresInHours)}
              onChange={(e) => setExpiresInHours(Number(e.target.value))}
            >
              <option value="1">{t('gwShare.exp1h')}</option>
              <option value="12">{t('gwShare.exp12h')}</option>
              <option value="24">{t('gwShare.exp24h')}</option>
              <option value="168">{t('gwShare.exp7d')}</option>
            </Select>
          </Field>
          <Field label={t('gwShare.policyField')}>
            <Select
              value={burnAfterReading ? 'burn' : 'multi'}
              onChange={(e) => setBurnAfterReading(e.target.value === 'burn')}
            >
              <option value="burn">{t('gwShare.policyBurn')}</option>
              <option value="multi">{t('gwShare.policyMulti')}</option>
            </Select>
          </Field>
        </div>
        <Button type="submit" loading={creatingShare} className="w-full">
          {t('gwShare.createLinkBtn')}
        </Button>
      </form>

      {createdShareUrl ? (
        <Callout tone="success" title={t('gwShare.linkReadyTitle')} className="animate-panel-swap mt-4">
          <div className="flex items-center justify-between gap-2">
            <code className="block truncate font-mono text-xs">{createdShareUrl}</code>
            <CopyButton
              value={createdShareUrl}
              label={t('gwShare.copyLink')}
              toastLabel={t('gwShare.linkToast')}
              className="shrink-0"
            />
          </div>
        </Callout>
      ) : null}

      {shares.length > 0 ? (
        <div className="mt-4 space-y-2">
          {shares.slice(0, 6).map((s) => {
            const inactive = Boolean(s.revokedAt) || s.viewsUsed >= s.maxViews;
            const statusText = s.revokedAt
              ? t('common.revoked')
              : inactive
                ? t('gwShare.statusBurned')
                : t('gwShare.statusExpires', { time: relativeTime(s.expiresAt, locale) });
            return (
              <div
                key={s.id}
                className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2 text-xs"
              >
                <div className="min-w-0">
                  <div className="truncate font-medium text-mist-100">{s.label}</div>
                  <div className="text-mist-500 tabular-nums">
                    {t('gwShare.viewsMeta', { used: s.viewsUsed, max: s.maxViews, status: statusText })}
                  </div>
                </div>
                {!inactive ? (
                  <Button variant="ghost" size="sm" onClick={() => void handleRevokeShare(s.id)}>
                    {t('common.revoke')}
                  </Button>
                ) : null}
              </div>
            );
          })}
        </div>
      ) : null}
    </Card>
  );
}
