import { useMemo, useState } from 'react';
import {
  MAX_JIT_LEASE_TTL_SECONDS,
  MIN_JIT_LEASE_TTL_SECONDS,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import {
  renderVarlockSchema,
  selectExportableVarlockCredentials,
} from '../../lib/varlock-schema';
import { CopyButton } from '../clavis-widgets';
import { DownloadIcon } from '../icons';
import { Modal } from '../modal';
import { Badge, Button, Field, Input, Select } from '../ui';

type ProxyExportMode = 'strict' | 'standard' | 'off';

export function VarlockSchemaModal({
  open,
  onClose,
  credentials,
}: {
  open: boolean;
  onClose: () => void;
  credentials: ReadonlyArray<ServiceCredentialDTO>;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [proxyMode, setProxyMode] = useState<ProxyExportMode>('strict');
  const [ttlInput, setTtlInput] = useState(300);
  const [waitForApproval, setWaitForApproval] = useState(true);

  const { eligible, skippedCount } = useMemo(
    () => selectExportableVarlockCredentials(credentials),
    [credentials],
  );

  const clampedTtl = useMemo(() => {
    if (!Number.isFinite(ttlInput)) return 300;
    return Math.max(
      MIN_JIT_LEASE_TTL_SECONDS,
      Math.min(MAX_JIT_LEASE_TTL_SECONDS, Math.round(ttlInput)),
    );
  }, [ttlInput]);

  const schemaText = useMemo(
    () =>
      renderVarlockSchema(eligible, {
        includeProxy: proxyMode !== 'off',
        strictProxy: proxyMode === 'strict',
        ttlSeconds: clampedTtl,
        waitForApproval,
      }),
    [eligible, proxyMode, clampedTtl, waitForApproval],
  );

  const handleDownload = () => {
    const blob = new Blob([schemaText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = '.env.schema';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    toast.push(t('gwVarlock.toastDownloaded'), 'success');
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('gwVarlock.title')}
      description={t('gwVarlock.desc')}
      width="max-w-2xl"
      footer={
        <>
          <Button type="button" variant="ghost" onClick={onClose}>
            {t('common.close')}
          </Button>
          <CopyButton
            value={schemaText}
            label={t('gwVarlock.copySchema')}
            toastLabel=".env.schema"
            variant="secondary"
          />
          <Button type="button" size="sm" onClick={handleDownload}>
            <DownloadIcon className="h-3.5 w-3.5" />
            {t('gwVarlock.downloadBtn')}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t('gwVarlock.proxyModeField')}>
            <Select
              value={proxyMode}
              onChange={(e) => setProxyMode(e.target.value as ProxyExportMode)}
            >
              <option value="strict">{t('gwVarlock.proxyStrict')}</option>
              <option value="standard">{t('gwVarlock.proxyStandard')}</option>
              <option value="off">{t('gwVarlock.proxyOff')}</option>
            </Select>
          </Field>
          <Field label={t('gwVarlock.ttlField')}>
            <Input
              type="number"
              min={MIN_JIT_LEASE_TTL_SECONDS}
              max={MAX_JIT_LEASE_TTL_SECONDS}
              value={ttlInput}
              onChange={(e) => setTtlInput(Number(e.target.value))}
            />
          </Field>
        </div>

        <label className="flex cursor-pointer items-center gap-2 text-xs text-mist-300">
          <input
            type="checkbox"
            checked={waitForApproval}
            onChange={(e) => setWaitForApproval(e.target.checked)}
            className="h-4 w-4 rounded border-white/20 bg-ink-950 accent-brass-300"
          />
          <span>{t('gwVarlock.waitApprovalLabel')}</span>
        </label>

        <div className="flex flex-wrap items-center gap-2">
          <Badge tone="green">
            {t('gwVarlock.exportedSummary', { count: eligible.length })}
          </Badge>
          {skippedCount > 0 ? (
            <Badge tone="neutral">
              {t('gwVarlock.skippedNote', { count: skippedCount })}
            </Badge>
          ) : null}
        </div>

        <div className="rounded-xl border border-white/10 bg-ink-950/75 p-3">
          <div className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.14em] text-mist-500">
            {t('gwVarlock.previewLabel')}
          </div>
          <pre className="max-h-80 overflow-auto font-mono text-[11px] leading-relaxed text-mist-200 scrollbar-thin">
            {schemaText}
          </pre>
        </div>
      </div>
    </Modal>
  );
}
