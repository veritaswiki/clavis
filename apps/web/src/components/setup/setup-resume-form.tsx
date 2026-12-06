import type { FormEvent } from 'react';
import { useI18n } from '../../lib/i18n';
import type { SetupFieldKey } from '../../lib/setup-validation';
import { ArrowRightIcon } from '../icons';
import { PasswordStrengthBar } from '../password-strength-bar';
import { Button, Field, Input, PasswordInput } from '../ui';

export interface SetupResumeFormProps {
  needDomain: boolean;
  needVault: boolean;
  domainInput: string;
  vaultMaster: string;
  confirmVaultMaster: string;
  fieldErrors: Partial<Record<SetupFieldKey, string>>;
  busy: boolean;
  onDomainChange: (value: string) => void;
  onVaultMasterChange: (value: string) => void;
  onConfirmVaultMasterChange: (value: string) => void;
  onSubmit: (event: FormEvent) => void;
}

export function SetupResumeForm({
  needDomain,
  needVault,
  domainInput,
  vaultMaster,
  confirmVaultMaster,
  fieldErrors,
  busy,
  onDomainChange,
  onVaultMasterChange,
  onConfirmVaultMasterChange,
  onSubmit,
}: SetupResumeFormProps) {
  const { t } = useI18n();

  return (
    <form className="space-y-4" onSubmit={onSubmit} noValidate>
      {needDomain ? (
        <Field label={t('setup.domainLabel')} htmlFor="setup-domain" error={fieldErrors.domain}>
          <Input
            id="setup-domain"
            value={domainInput}
            onChange={(e) => onDomainChange(e.target.value)}
            placeholder="example.com"
            className="font-mono"
            aria-invalid={Boolean(fieldErrors.domain) || undefined}
            aria-describedby={fieldErrors.domain ? 'setup-domain-error' : undefined}
            required
          />
        </Field>
      ) : null}

      {needVault ? (
        <>
          <Field
            label={t('setup.masterPassLabel')}
            htmlFor="setup-master"
            hint={t('setup.masterPassHint')}
            error={fieldErrors.vaultMaster}
          >
            <PasswordInput
              id="setup-master"
              autoComplete="new-password"
              value={vaultMaster}
              onChange={(e) => onVaultMasterChange(e.target.value)}
              placeholder={t('setup.masterPassPlaceholder')}
              aria-invalid={Boolean(fieldErrors.vaultMaster) || undefined}
              aria-describedby={
                fieldErrors.vaultMaster ? 'setup-master-error' : 'setup-master-hint'
              }
              required
            />
            <PasswordStrengthBar password={vaultMaster} confirmPassword={confirmVaultMaster} />
          </Field>

          <Field
            label={t('setup.confirmMasterPass')}
            htmlFor="setup-master-confirm"
            error={fieldErrors.confirmVaultMaster}
          >
            <PasswordInput
              id="setup-master-confirm"
              autoComplete="new-password"
              value={confirmVaultMaster}
              onChange={(e) => onConfirmVaultMasterChange(e.target.value)}
              placeholder={t('setup.repeatPlaceholder')}
              aria-invalid={Boolean(fieldErrors.confirmVaultMaster) || undefined}
              aria-describedby={
                fieldErrors.confirmVaultMaster ? 'setup-master-confirm-error' : undefined
              }
              required
            />
          </Field>
        </>
      ) : null}

      <Button type="submit" size="lg" className="w-full" loading={busy}>
        {t('setup.launchBtn')}
        <ArrowRightIcon className="h-4 w-4" />
      </Button>
    </form>
  );
}
