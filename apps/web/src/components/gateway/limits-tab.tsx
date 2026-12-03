import { useState, type FormEvent } from 'react';
import {
  DEFAULT_TOOL_DAILY_LIMITS,
  GATEWAY_TOOL_NAMES,
  errorMessage,
  type GatewayToolName,
  type ServiceCredentialDTO,
  type ToolQuotaDTO,
  type ToolUsageDTO,
} from '@clavis/shared';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import { AlertIcon } from '../icons';
import { Badge, Button, Card, Field, Input, ProgressBar, Select } from '../ui';
import { getGatewayToolLabel } from './shared';

export function GatewayLimitsTab({
  credentials,
  quotas,
  usage,
  onRefreshLimits,
}: {
  credentials: ReadonlyArray<ServiceCredentialDTO>;
  quotas: ReadonlyArray<ToolQuotaDTO>;
  usage: ReadonlyArray<ToolUsageDTO>;
  onRefreshLimits: () => Promise<void>;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [quotaCredId, setQuotaCredId] = useState('*');
  const [quotaTool, setQuotaTool] = useState<string>('http.post');
  const [quotaLimit, setQuotaLimit] = useState(100);
  const [quotaCost, setQuotaCost] = useState('');
  const [savingQuota, setSavingQuota] = useState(false);

  const handleResetQuota = async (credentialId: string, toolName: string) => {
    try {
      await gatewayApi.resetQuota({ credentialId, toolName });
      toast.push(t('gwLim.toastReset', { tool: toolName }), 'success');
      await onRefreshLimits();
    } catch (err) {
      toast.push(errorMessage(err, t('gwLim.errReset')), 'error');
    }
  };

  const handleSaveQuota = async (e: FormEvent) => {
    e.preventDefault();
    setSavingQuota(true);
    try {
      await gatewayApi.upsertQuota({
        credentialId: quotaCredId,
        toolName: quotaTool,
        dailyCallLimit: quotaLimit,
        dailyCostLimitUsd: quotaCost.trim() ? Number(quotaCost) : null,
      });
      toast.push(t('gwLim.toastSaved', { tool: quotaTool }), 'success');
      await onRefreshLimits();
    } catch (err) {
      toast.push(errorMessage(err, t('gwLim.errSave')), 'error');
    } finally {
      setSavingQuota(false);
    }
  };

  return (
    <div className="animate-panel-swap grid gap-6 lg:grid-cols-[minmax(0,1fr)_340px]">
      <Card className="p-5 sm:p-6">
        <h2 className="font-display text-xl text-fg-primary">{t('gwLim.title')}</h2>
        <p className="mt-1 text-xs text-fg-muted">{t('gwLim.desc')}</p>

        {usage.length === 0 && quotas.length === 0 ? (
          <div className="mt-6 rounded-xl border border-dashed border-edge p-6 text-center text-xs leading-relaxed text-fg-subtle">
            {t('gwLim.empty', {
              reads: DEFAULT_TOOL_DAILY_LIMITS['http.get'],
              posts: DEFAULT_TOOL_DAILY_LIMITS['http.post'],
              writes: DEFAULT_TOOL_DAILY_LIMITS['http.write'],
              leases: DEFAULT_TOOL_DAILY_LIMITS['jit.lease'],
            })}
          </div>
        ) : (
          <div className="mt-5 space-y-3">
            {usage.map((u) => {
              const pct = Math.min(
                100,
                Math.round((u.callsUsed / Math.max(1, u.dailyCallLimit)) * 100),
              );
              const cred = credentials.find((c) => c.id === u.credentialId);
              return (
                <div
                  key={`${u.credentialId}:${u.toolName}`}
                  className="rounded-xl border border-edge bg-surface-subtle p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-medium text-fg-primary">
                        {u.toolName}
                      </span>
                      <Badge tone="neutral">
                        {cred
                          ? cred.service
                          : u.credentialId === 'mail'
                            ? t('gwLim.scopeMail')
                            : t('gwLim.scopeGlobal')}
                      </Badge>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {u.stoppedForToday ? (
                        <Badge tone="red">
                          <AlertIcon className="h-3 w-3" />
                          {t('gwLim.stoppedToday')}
                        </Badge>
                      ) : (
                        <Badge tone={pct >= 80 ? 'amber' : 'green'}>
                          {t('gwLim.pctUsed', { pct })}
                        </Badge>
                      )}
                      <span className="font-mono text-xs text-fg-secondary tabular-nums">
                        {t('gwLim.callsCount', { used: u.callsUsed, limit: u.dailyCallLimit })}
                        {u.dailyCostLimitUsd != null
                          ? ` · $${u.costUsedUsd.toFixed(2)}/$${u.dailyCostLimitUsd.toFixed(2)}`
                          : ''}
                      </span>
                      {u.stoppedForToday || u.callsUsed > 0 ? (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="whitespace-nowrap"
                          onClick={() => void handleResetQuota(u.credentialId, u.toolName)}
                        >
                          {t('gwLim.resetToday')}
                        </Button>
                      ) : null}
                    </div>
                  </div>
                  <ProgressBar
                    percent={pct}
                    tone={u.stoppedForToday ? 'red' : pct >= 80 ? 'amber' : 'green'}
                    className="mt-2.5 h-2"
                  />
                </div>
              );
            })}

            {quotas.length > 0 ? (
              <div className="pt-3">
                <div className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-fg-subtle">
                  {t('gwLim.customHeading')}
                </div>
                <div className="divide-y divide-edge-subtle rounded-xl border border-edge">
                  {quotas.map((q) => {
                    const cred = credentials.find((c) => c.id === q.credentialId);
                    const scopeName = cred
                      ? cred.service
                      : q.credentialId === '*'
                        ? t('gwLim.allServices')
                        : q.credentialId;
                    return (
                      <div
                        key={q.id}
                        className="flex items-center justify-between px-4 py-2.5 text-xs"
                      >
                        <div className="flex items-center gap-2">
                          <code className="font-mono text-fg-primary">{q.toolName}</code>
                          <span className="text-fg-subtle">
                            {t('gwLim.onScope', { scope: scopeName })}
                          </span>
                        </div>
                        <div className="font-mono text-fg-secondary tabular-nums">
                          {t('gwLim.perDay', { limit: q.dailyCallLimit })}
                          {q.dailyCostLimitUsd != null
                            ? ` · ${t('gwLim.perDay', { limit: `$${q.dailyCostLimitUsd}` })}`
                            : ''}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : null}
          </div>
        )}
      </Card>

      <Card className="h-fit p-5 sm:p-6">
        <h3 className="font-display text-lg text-fg-primary">{t('gwLim.formTitle')}</h3>
        <p className="mt-1 text-xs text-fg-muted">{t('gwLim.formDesc')}</p>
        <form onSubmit={handleSaveQuota} className="mt-4 space-y-3">
          <Field label={t('gwLim.serviceScope')}>
            <Select value={quotaCredId} onChange={(e) => setQuotaCredId(e.target.value)}>
              <option value="*">{t('gwLim.allServicesDefault')}</option>
              <option value="mail">{t('gwLim.mailConnector')}</option>
              {credentials.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.service} · {c.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={t('gwLim.toolField')}>
            <Select value={quotaTool} onChange={(e) => setQuotaTool(e.target.value)}>
              {GATEWAY_TOOL_NAMES.map((tool: GatewayToolName) => (
                <option key={tool} value={tool}>
                  {getGatewayToolLabel(tool, t)}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={t('gwLim.maxCallsField')}>
            <Input
              type="number"
              min={1}
              max={100000}
              value={quotaLimit}
              onChange={(e) => setQuotaLimit(Number(e.target.value))}
            />
          </Field>
          <Field label={t('gwLim.usdCapField')} hint={t('gwLim.usdCapHint')}>
            <Input
              type="number"
              step="0.01"
              min="0"
              placeholder={t('gwLim.usdCapPlaceholder')}
              value={quotaCost}
              onChange={(e) => setQuotaCost(e.target.value)}
            />
          </Field>
          <Button type="submit" loading={savingQuota} className="w-full">
            {t('gwLim.saveBtn')}
          </Button>
        </form>
      </Card>
    </div>
  );
}
