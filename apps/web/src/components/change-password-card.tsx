import { useState, type FormEvent } from 'react';
import { errorMessage } from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useToast } from '../lib/toast';
import { PasswordStrengthBar } from './password-strength-bar';
import { LockIcon } from './icons';
import { Button, Callout, Card, Field, PasswordInput } from './ui';

export function ChangePasswordCard({ onAuditChange }: { onAuditChange?: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const [currentSecret, setCurrentSecret] = useState('');
  const [newSecret, setNewSecret] = useState('');
  const [confirmSecret, setConfirmSecret] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    if (!currentSecret) {
      setError(t('changePass.errCurrentRequired'));
      return;
    }
    if (newSecret.length < 12) {
      setError(t('changePass.errMinLength'));
      return;
    }
    if (newSecret !== confirmSecret) {
      setError(t('changePass.errMismatch'));
      return;
    }
    if (newSecret === currentSecret) {
      setError(t('changePass.errSame'));
      return;
    }

    setSaving(true);
    try {
      await api.changePassword(currentSecret, newSecret);
      setCurrentSecret('');
      setNewSecret('');
      setConfirmSecret('');
      toast.push(t('changePass.toastUpdated'), 'success');
      onAuditChange?.();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card className="p-6">
      <div className="flex items-center gap-2">
        <LockIcon className="h-4 w-4 text-brass-300" />
        <h2 className="font-display text-xl text-fg-primary">{t('changePass.title')}</h2>
      </div>
      <p className="mt-1 text-xs leading-relaxed text-fg-subtle">{t('changePass.desc')}</p>

      {error ? (
        <div className="mt-4">
          <Callout tone="danger">{error}</Callout>
        </div>
      ) : null}

      <form className="mt-4 space-y-3" onSubmit={submit}>
        <Field label={t('changePass.currentLabel')} htmlFor="change-pass-current">
          <PasswordInput
            id="change-pass-current"
            autoComplete="current-password"
            value={currentSecret}
            onChange={(e) => setCurrentSecret(e.target.value)}
            placeholder={t('changePass.currentPlaceholder')}
            required
          />
        </Field>
        <Field
          label={t('changePass.newLabel')}
          htmlFor="change-pass-new"
          hint={t('changePass.newHint')}
        >
          <PasswordInput
            id="change-pass-new"
            autoComplete="new-password"
            value={newSecret}
            onChange={(e) => setNewSecret(e.target.value)}
            placeholder={t('changePass.newPlaceholder')}
            required
          />
          <PasswordStrengthBar password={newSecret} confirmPassword={confirmSecret} />
        </Field>
        <Field label={t('changePass.confirmLabel')} htmlFor="change-pass-confirm">
          <PasswordInput
            id="change-pass-confirm"
            autoComplete="new-password"
            value={confirmSecret}
            onChange={(e) => setConfirmSecret(e.target.value)}
            placeholder={t('changePass.confirmPlaceholder')}
            required
          />
        </Field>
        <div className="flex justify-end pt-1">
          <Button type="submit" loading={saving}>
            {t('changePass.submitBtn')}
          </Button>
        </div>
      </form>
    </Card>
  );
}
