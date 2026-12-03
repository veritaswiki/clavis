import { useEffect, useState, type FormEvent } from 'react';
import {
  GATEWAY_SERVICE_PRESETS,
  detectApiKeyCandidates,
  errorMessage,
  type AgentConnectionDTO,
  type CredentialOwnerMode,
  type GatewayServicePreset,
  type IdentityDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import {
  applyDetectedProviderToPolicyState,
  createDefaultCredentialPolicyState,
  credentialPolicyStateFromDto,
  formatAuthModeSummary,
  parsePathPatterns,
  shouldAutoExpandPolicySection,
  validateAndBuildCredentialPolicy,
  type CredentialPolicyFormState,
} from '../../lib/credential-policy';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import { ChevronDownIcon, SparkIcon } from '../icons';
import { Modal } from '../modal';
import { Badge, Button, Disclosure, Field, Input, PasswordInput, Select, cn } from '../ui';
import { CredentialPolicyFields } from './credential-policy-fields';

export function GatewayCredentialModal({
  open,
  editingCred,
  agents,
  identities,
  onClose,
  onSaved,
}: {
  open: boolean;
  editingCred: ServiceCredentialDTO | null;
  agents: ReadonlyArray<AgentConnectionDTO>;
  identities: ReadonlyArray<IdentityDTO>;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const defaultPreset = GATEWAY_SERVICE_PRESETS[0]!;
  const [credService, setCredService] = useState(
    () => editingCred?.service ?? defaultPreset.name,
  );
  const [credGroup, setCredGroup] = useState(
    () => editingCred?.groupName ?? defaultPreset.group,
  );
  const [credLabel, setCredLabel] = useState(
    () => editingCred?.label ?? `${defaultPreset.name} Production`,
  );
  const [credOwnerMode, setCredOwnerMode] = useState<CredentialOwnerMode>(
    () => editingCred?.ownerMode ?? 'shared',
  );
  const [credAssignedAgentId, setCredAssignedAgentId] = useState(
    () => editingCred?.assignedAgentId ?? '',
  );
  const [credIdentityId, setCredIdentityId] = useState(
    () => editingCred?.identityId ?? '',
  );
  const [credDomains, setCredDomains] = useState(
    () => editingCred?.allowedDomains.join(', ') ?? defaultPreset.domains.join(', '),
  );
  const [credProbeUrl, setCredProbeUrl] = useState(
    () => editingCred?.probeUrl ?? defaultPreset.probeUrl,
  );
  const [policy, setPolicy] = useState<CredentialPolicyFormState>(() =>
    editingCred
      ? credentialPolicyStateFromDto(editingCred)
      : createDefaultCredentialPolicyState(defaultPreset),
  );
  const [credSecret, setCredSecret] = useState('');
  const [detectedProvider, setDetectedProvider] = useState<string | null>(null);
  const [showAdvancedCred, setShowAdvancedCred] = useState(() =>
    editingCred ? shouldAutoExpandPolicySection(editingCred) : false,
  );
  const [savingCred, setSavingCred] = useState(false);

  const applyPreset = (preset: GatewayServicePreset) => {
    setCredService(preset.name);
    setCredGroup(preset.group);
    setCredLabel(`${preset.name} Production`);
    setCredDomains(preset.domains.join(', '));
    setCredProbeUrl(preset.probeUrl);
    setPolicy(createDefaultCredentialPolicyState(preset));
  };

  useEffect(() => {
    if (!open) return;
    if (editingCred) {
      setCredService(editingCred.service);
      setCredGroup(editingCred.groupName);
      setCredLabel(editingCred.label);
      setCredOwnerMode(editingCred.ownerMode);
      setCredAssignedAgentId(editingCred.assignedAgentId ?? '');
      setCredIdentityId(editingCred.identityId ?? '');
      setCredDomains(editingCred.allowedDomains.join(', '));
      setCredProbeUrl(editingCred.probeUrl ?? '');
      setPolicy(credentialPolicyStateFromDto(editingCred));
      setShowAdvancedCred(shouldAutoExpandPolicySection(editingCred));
    } else {
      applyPreset(GATEWAY_SERVICE_PRESETS[0]!);
      setCredOwnerMode('shared');
      setCredAssignedAgentId('');
      setCredIdentityId('');
      setShowAdvancedCred(false);
    }
    setCredSecret('');
    setDetectedProvider(null);
  }, [open, editingCred]);

  const handleSecretChange = (value: string) => {
    setCredSecret(value);
    if (editingCred || value.trim().length < 16) {
      setDetectedProvider(null);
      return;
    }
    const candidates = detectApiKeyCandidates(value.trim());
    const match = candidates[0];
    if (!match) {
      setDetectedProvider(null);
      return;
    }
    setDetectedProvider(match.provider);
    const preset = GATEWAY_SERVICE_PRESETS.find(
      (p) => p.name.toLowerCase() === match.provider.toLowerCase(),
    );
    if (preset) {
      applyPreset(preset);
    } else {
      setCredService(match.provider);
      setCredLabel(`${match.provider} Production`);
      if (match.suggestedDomains.length > 0) setCredDomains(match.suggestedDomains.join(', '));
      setPolicy((prev) => applyDetectedProviderToPolicyState(prev, match));
    }
  };

  const handleSaveCredential = async (e: FormEvent) => {
    e.preventDefault();
    if (!editingCred && !credService.trim()) {
      toast.push(t('gwCred.errServiceRequired'), 'error');
      setShowAdvancedCred(true);
      return;
    }
    if (!credGroup.trim()) {
      toast.push(t('gwCred.errGroupRequired'), 'error');
      setShowAdvancedCred(true);
      return;
    }
    const domains = credDomains
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (domains.length === 0) {
      toast.push(t('gwCred.errDomainsRequired'), 'error');
      setShowAdvancedCred(true);
      return;
    }

    const built = validateAndBuildCredentialPolicy(policy);
    if (!built.ok) {
      const msg =
        'params' in built.error ? t(built.error.key, built.error.params) : t(built.error.key);
      toast.push(msg, 'error');
      setShowAdvancedCred(true);
      return;
    }

    setSavingCred(true);
    try {
      if (editingCred) {
        await gatewayApi.updateCredential(editingCred.id, {
          identityId: credIdentityId || null,
          groupName: credGroup.trim() || 'default',
          ownerMode: credOwnerMode,
          assignedAgentId: credOwnerMode === 'agent' ? credAssignedAgentId || null : null,
          label: credLabel.trim(),
          allowedDomains: domains,
          allowedPaths: built.allowedPaths,
          deniedPaths: built.deniedPaths,
          authInjection: built.authInjection,
          probeUrl: credProbeUrl.trim() || null,
          ...(credSecret.trim() ? { secretValue: credSecret.trim() } : {}),
        });
        toast.push(
          credSecret.trim() ? t('gwCred.toastRotated') : t('gwCred.toastUpdated'),
          'success',
        );
      } else {
        await gatewayApi.createCredential({
          identityId: credIdentityId || null,
          service: credService.trim(),
          groupName: credGroup.trim() || 'default',
          ownerMode: credOwnerMode,
          assignedAgentId: credOwnerMode === 'agent' ? credAssignedAgentId || null : null,
          label: credLabel.trim(),
          allowedDomains: domains,
          allowedPaths: built.allowedPaths,
          deniedPaths: built.deniedPaths,
          authInjection: built.authInjection,
          probeUrl: credProbeUrl.trim() || null,
          secretValue: credSecret.trim(),
        });
        toast.push(t('gwCred.toastStored', { service: credService }), 'success');
      }
      onClose();
      await onSaved();
    } catch (err) {
      toast.push(errorMessage(err, t('gwCred.errSave')), 'error');
    } finally {
      setSavingCred(false);
    }
  };

  const allowCount = parsePathPatterns(policy.allowedPathsText).valid.length;
  const denyCount = parsePathPatterns(policy.deniedPathsText).valid.length;
  const pathSummary =
    allowCount > 0 && denyCount > 0
      ? ` · ${t('gwSvc.pathPolicyBoth', { allow: allowCount, deny: denyCount })}`
      : allowCount > 0
        ? ` · ${t('gwSvc.pathPolicyAllow', { allow: allowCount })}`
        : denyCount > 0
          ? ` · ${t('gwSvc.pathPolicyDeny', { deny: denyCount })}`
          : '';

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={
        editingCred
          ? t('gwCred.editTitle', { service: editingCred.service })
          : t('gwCred.addTitle')
      }
      description={editingCred ? t('gwCred.editDesc') : t('gwCred.addDesc')}
      width="max-w-2xl"
    >
      <form onSubmit={handleSaveCredential} className="space-y-4">
        {!editingCred ? (
          <div>
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-mist-300">{t('gwCred.presetLabel')}</span>
              {detectedProvider ? (
                <Badge tone="green" className="animate-pop">
                  <SparkIcon className="h-3 w-3" />
                  {t('gwCred.detected', { provider: detectedProvider })}
                </Badge>
              ) : null}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {GATEWAY_SERVICE_PRESETS.map((p) => (
                <button
                  key={p.name}
                  type="button"
                  onClick={() => {
                    setDetectedProvider(null);
                    applyPreset(p);
                  }}
                  className={cn(
                    'interactive-lift rounded-lg border px-2.5 py-1 text-xs font-medium',
                    credService === p.name
                      ? 'border-brass-300/60 bg-brass-300/15 text-brass-200'
                      : 'border-white/10 bg-white/[0.02] text-mist-400 hover:text-mist-100',
                  )}
                >
                  {p.name}
                </button>
              ))}
            </div>
          </div>
        ) : null}

        <Field
          label={editingCred ? t('gwCred.secretEditLabel') : t('gwCred.secretAddLabel')}
          hint={t('gwCred.secretHint')}
        >
          <PasswordInput
            autoComplete="off"
            value={credSecret}
            onChange={(e) => handleSecretChange(e.target.value)}
            placeholder={
              editingCred ? t('gwCred.secretEditPlaceholder') : t('gwCred.secretAddPlaceholder')
            }
            autoFocus
            required={!editingCred}
          />
        </Field>

        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t('gwCred.labelField')}>
            <Input
              value={credLabel}
              onChange={(e) => setCredLabel(e.target.value)}
              placeholder="OpenAI Production"
              required
            />
          </Field>
          <Field label={t('gwCred.ownerField')}>
            <Select
              value={credOwnerMode}
              onChange={(e) => setCredOwnerMode(e.target.value as CredentialOwnerMode)}
            >
              <option value="shared">{t('gwCred.ownerSharedOpt')}</option>
              <option value="human">{t('gwCred.ownerHumanOpt')}</option>
              <option value="agent">{t('gwCred.ownerAgentOpt')}</option>
            </Select>
          </Field>
        </div>

        {credOwnerMode === 'agent' ? (
          <Field label={t('gwCred.assignedAgentField')}>
            <Select
              value={credAssignedAgentId}
              onChange={(e) => setCredAssignedAgentId(e.target.value)}
            >
              <option value="">{t('gwCred.anyAgentOpt')}</option>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </Select>
          </Field>
        ) : null}

        <div className="rounded-xl border border-white/[0.07] bg-white/[0.02]">
          <button
            type="button"
            onClick={() => setShowAdvancedCred((v) => !v)}
            aria-expanded={showAdvancedCred}
            className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs text-mist-300 transition-colors hover:text-mist-50"
          >
            <div className="min-w-0">
              <span className="font-medium">{t('gwCred.routingToggle')}</span>
              <span className="ml-2 truncate font-mono text-[11px] text-mist-500">
                {credDomains || 'custom'} · {formatAuthModeSummary(policy)}
                {pathSummary} · group:{credGroup || 'default'}
              </span>
            </div>
            <ChevronDownIcon
              className={cn(
                'h-4 w-4 shrink-0 text-mist-400 transition-transform duration-200 ease-[var(--ease-apple)]',
                showAdvancedCred && 'rotate-180',
              )}
            />
          </button>
          <Disclosure open={showAdvancedCred}>
            <div className="space-y-3.5 border-t border-white/[0.06] px-3.5 py-3.5">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t('gwCred.serviceField')}>
                  <Input
                    value={credService}
                    onChange={(e) => setCredService(e.target.value)}
                    disabled={Boolean(editingCred)}
                  />
                </Field>
                <Field label={t('gwCred.groupField')}>
                  <Input
                    value={credGroup}
                    onChange={(e) => setCredGroup(e.target.value)}
                    placeholder="llm, infra, code"
                  />
                </Field>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t('gwCred.domainsField')} hint={t('gwCred.domainsHint')}>
                  <Input
                    value={credDomains}
                    onChange={(e) => setCredDomains(e.target.value)}
                    placeholder="api.openai.com, *.openai.com"
                  />
                </Field>
                <Field label={t('gwCred.probeUrlField')}>
                  <Input
                    value={credProbeUrl}
                    onChange={(e) => setCredProbeUrl(e.target.value)}
                    placeholder="https://api.example.com/v1/health"
                  />
                </Field>
              </div>

              <CredentialPolicyFields value={policy} onChange={setPolicy} />

              {credOwnerMode !== 'agent' && identities.length > 0 ? (
                <Field label={t('gwCred.linkAliasField')}>
                  <Select value={credIdentityId} onChange={(e) => setCredIdentityId(e.target.value)}>
                    <option value="">{t('gwCred.noneOpt')}</option>
                    {identities.map((id) => (
                      <option key={id.id} value={id.id}>
                        {id.site} ({id.alias})
                      </option>
                    ))}
                  </Select>
                </Field>
              ) : null}
            </div>
          </Disclosure>
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="secondary" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" loading={savingCred}>
            {editingCred ? t('gwCred.saveChanges') : t('gwCred.storeCustody')}
          </Button>
        </div>
      </form>
    </Modal>
  );
}
