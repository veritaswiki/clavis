import { useEffect, useState, type FormEvent } from 'react';
import {
  buildVarlockAgentSnippet,
  errorMessage,
  type AgentClientType,
  type AgentConnectionCreatedDTO,
  type ApiPermissionTier,
} from '@clavis/shared';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import { CopyButton } from '../clavis-widgets';
import { Modal } from '../modal';
import { Button, Callout, Field, Input, Select } from '../ui';

export function ConnectAgentModal({
  open,
  mcpUrl,
  onClose,
  onCreated,
}: {
  open: boolean;
  mcpUrl: string;
  onClose: () => void;
  onCreated: (created: AgentConnectionCreatedDTO) => Promise<void>;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [agentName, setAgentName] = useState('');
  const [agentClientType, setAgentClientType] = useState<AgentClientType>('mcp');
  const [agentExpiryDays, setAgentExpiryDays] = useState(30);
  const [agentDefaultTier, setAgentDefaultTier] = useState<ApiPermissionTier>('off');
  const [creating, setCreating] = useState(false);
  const [createdAgent, setCreatedAgent] = useState<AgentConnectionCreatedDTO | null>(null);

  useEffect(() => {
    if (!open) {
      setCreatedAgent(null);
      setAgentName('');
    }
  }, [open]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!agentName.trim()) return;
    setCreating(true);
    try {
      const created = await gatewayApi.createAgent({
        name: agentName.trim(),
        clientType: agentClientType,
        expiresInDays: agentExpiryDays,
        defaultTier: agentDefaultTier,
      });
      setCreatedAgent(created);
      setAgentName('');
      toast.push(t('gwConn.toastConnected', { name: created.name }), 'success');
      await onCreated(created);
    } catch (err) {
      toast.push(errorMessage(err, t('gwConn.errConnect')), 'error');
    } finally {
      setCreating(false);
    }
  };

  const mcpSnippetJson = createdAgent
    ? JSON.stringify(
        {
          mcpServers: {
            clavis: {
              type: 'http',
              url: mcpUrl,
              headers: { Authorization: `Bearer ${createdAgent.token}` },
            },
          },
        },
        null,
        2,
      )
    : '';

  const origin =
    typeof window !== 'undefined' && window.location?.origin ? window.location.origin : '';

  const varlockSnippet = createdAgent
    ? buildVarlockAgentSnippet(origin, createdAgent.token)
    : '';

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('gwConn.title')}
      description={t('gwConn.desc')}
      width="max-w-lg"
      form={createdAgent ? undefined : { id: 'connect-agent-form', onSubmit: handleSubmit }}
      footer={
        createdAgent ? (
          <Button type="button" onClick={onClose}>
            {t('gwConn.done')}
          </Button>
        ) : (
          <>
            <Button type="button" variant="ghost" onClick={onClose}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" form="connect-agent-form" loading={creating}>
              {t('gwConn.generateBtn')}
            </Button>
          </>
        )
      }
    >
      {createdAgent ? (
        <div className="animate-panel-swap space-y-4">
          <Callout tone="success" title={t('gwConn.readyTitle', { name: createdAgent.name })}>
            {t('gwConn.readyDesc')}
          </Callout>

          <div className="rounded-xl border border-edge bg-surface-subtle p-3">
            <div className="mb-1 flex items-center justify-between text-xs text-fg-muted">
              <span>{t('gwConn.bearerLabel')}</span>
              <CopyButton value={createdAgent.token} label={t('gwConn.copyToken')} sensitive />
            </div>
            <code className="block break-all font-mono text-xs text-brass-200">
              {createdAgent.token}
            </code>
          </div>

          <div className="rounded-xl border border-edge bg-surface-subtle p-3">
            <div className="mb-1 flex items-center justify-between text-xs text-fg-muted">
              <span>{t('gwConn.mcpConfigLabel')}</span>
              <CopyButton value={mcpSnippetJson} label={t('gwConn.copyJson')} sensitive />
            </div>
            <pre className="overflow-x-auto font-mono text-[11px] text-fg-secondary">
              {mcpSnippetJson}
            </pre>
          </div>

          <div className="rounded-xl border border-edge bg-surface-subtle p-3">
            <div className="mb-1 flex items-center justify-between text-xs text-fg-muted">
              <span>{t('gwConn.cliLabel')}</span>
              <CopyButton
                value={`clavis login --url ${origin} --token ${createdAgent.token}`}
                label={t('gwConn.copyCommand')}
                sensitive
              />
            </div>
            <code className="block break-all font-mono text-[11px] text-fg-secondary">
              clavis login --url {origin} --token {createdAgent.token}
            </code>
          </div>

          <div className="rounded-xl border border-edge bg-surface-subtle p-3">
            <div className="mb-1 flex items-center justify-between text-xs text-fg-muted">
              <span>{t('gwConn.varlockLabel')}</span>
              <CopyButton value={varlockSnippet} label={t('gwConn.copySnippet')} sensitive />
            </div>
            <pre className="overflow-x-auto font-mono text-[11px] text-fg-secondary">
              {varlockSnippet}
            </pre>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <Field label={t('gwConn.nameLabel')}>
            <Input
              value={agentName}
              onChange={(e) => setAgentName(e.target.value)}
              placeholder={t('gwConn.namePlaceholder')}
              autoFocus
              required
            />
          </Field>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label={t('gwConn.typeLabel')}>
              <Select
                value={agentClientType}
                onChange={(e) => setAgentClientType(e.target.value as AgentClientType)}
              >
                <option value="mcp">{t('gwConn.typeMcp')}</option>
                <option value="cli">{t('gwConn.typeCli')}</option>
                <option value="hybrid">{t('gwConn.typeHybrid')}</option>
              </Select>
            </Field>
            <Field label={t('gwConn.expiresLabel')}>
              <Input
                type="number"
                min={1}
                max={365}
                value={agentExpiryDays}
                onChange={(e) => setAgentExpiryDays(Number(e.target.value))}
              />
            </Field>
            <Field label={t('gwConn.defaultTierLabel')}>
              <Select
                value={agentDefaultTier}
                onChange={(e) => setAgentDefaultTier(e.target.value as ApiPermissionTier)}
              >
                <option value="off">{t('gwConn.tierOffOpt')}</option>
                <option value="read">{t('gwConn.tierReadOpt')}</option>
                <option value="confirm">{t('gwConn.tierConfirmOpt')}</option>
                <option value="full">{t('gwConn.tierFullOpt')}</option>
              </Select>
            </Field>
          </div>
        </div>
      )}
    </Modal>
  );
}
