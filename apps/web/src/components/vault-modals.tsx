import type { FormEvent } from 'react';
import { generatePassword, type IdentityDTO, type VaultKdf } from '@clavis/shared';
import { useI18n } from '../lib/i18n';
import type { DecryptedVaultItem, VaultEditorState } from '../lib/vault-sync';
import { PasswordStrengthBar } from './password-strength-bar';
import { LockIcon, UnlockIcon } from './icons';
import { ConfirmModal, Modal } from './modal';
import {
  Button,
  Callout,
  Card,
  Field,
  Input,
  KeyValueRow,
  PageHeader,
  PasswordInput,
  Select,
  Textarea,
} from './ui';

export function VaultUnlockView({
  autoLockMinutes,
  activeKdf,
  unlockPass,
  onUnlockPassChange,
  unlockError,
  unlocking,
  onSubmit,
}: {
  autoLockMinutes: number;
  activeKdf: VaultKdf | null;
  unlockPass: string;
  onUnlockPassChange: (value: string) => void;
  unlockError: string | null;
  unlocking: boolean;
  onSubmit: (event: FormEvent) => void;
}) {
  const { locale, t } = useI18n();
  return (
    <>
      <PageHeader
        eyebrow={t('vault.eyebrow')}
        title={t('vaultUnlock.title')}
        description={t('vaultUnlock.desc')}
      />
      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_340px]">
        <Card className="p-6 sm:p-8">
          <div className="mb-6 flex h-12 w-12 items-center justify-center rounded-2xl border border-brass-300/20 bg-brass-300/[0.07] text-brass-300">
            <LockIcon className="h-5 w-5" />
          </div>
          <h2 className="font-display text-2xl text-fg-primary">{t('vaultUnlock.heading')}</h2>
          <p className="mt-2 max-w-md text-sm leading-relaxed text-fg-muted">
            {t('vaultUnlock.body', { minutes: autoLockMinutes })}
          </p>
          <form className="mt-6 max-w-md space-y-4" onSubmit={onSubmit}>
            <Field
              label={t('vaultUnlock.passLabel')}
              htmlFor="vault-unlock"
              error={unlockError}
              hint={t('vaultUnlock.passHint')}
            >
              <PasswordInput
                id="vault-unlock"
                autoComplete="current-password"
                value={unlockPass}
                onChange={(event) => onUnlockPassChange(event.target.value)}
                placeholder={t('vaultUnlock.passPlaceholder')}
                autoFocus
                required
              />
            </Field>
            <Button type="submit" size="lg" loading={unlocking}>
              <UnlockIcon className="h-4 w-4" />
              {t('vaultUnlock.submit')}
            </Button>
          </form>
        </Card>

        <div className="space-y-3">
          <Card className="p-5">
            <div className="text-[11px] uppercase tracking-[0.18em] text-fg-subtle">
              {t('vaultUnlock.cardHeading')}
            </div>
            <div className="mt-3 space-y-2 text-xs text-fg-secondary">
              <KeyValueRow label="KDF" value={activeKdf?.name ?? 'Argon2id'} mono className="gap-3" />
              <KeyValueRow
                label={t('vaultUnlock.rowParams')}
                value={
                  activeKdf?.name === 'PBKDF2-SHA256'
                    ? `${(activeKdf.iterations ?? 600_000).toLocaleString(locale)} iter`
                    : `${activeKdf?.memory ?? 64} MiB · ${activeKdf?.iterations ?? 3} iter`
                }
                mono
                className="gap-3"
              />
              <KeyValueRow
                label={t('vaultUnlock.rowCipher')}
                value="AES-256-GCM (clv1)"
                mono
                className="gap-3"
              />
              <KeyValueRow
                label={t('vaultUnlock.rowBinding')}
                value={t('vaultUnlock.bindingVal')}
                mono
                className="gap-3"
              />
            </div>
          </Card>
          <Callout tone="warning" title={t('vaultUnlock.noRecoveryTitle')}>
            {t('vaultUnlock.noRecoveryBody')}
          </Callout>
        </div>
      </div>
    </>
  );
}

export function VaultModals({
  identities,
  editor,
  onEditorChange,
  onIdentitySelectionChange,
  onCloseEditor,
  saving,
  onSaveItem,
  deleteFor,
  onCloseDelete,
  deleting,
  onDeleteItem,
  migrateOpen,
  onCloseMigrate,
  migratePass,
  onMigratePassChange,
  migrateError,
  migrating,
  onMigrateSubmit,
}: {
  identities: ReadonlyArray<IdentityDTO>;
  editor: VaultEditorState | null;
  onEditorChange: (next: VaultEditorState) => void;
  onIdentitySelectionChange: (identityId: string) => void;
  onCloseEditor: () => void;
  saving: boolean;
  onSaveItem: (event: FormEvent) => void;
  deleteFor: DecryptedVaultItem | null;
  onCloseDelete: () => void;
  deleting: boolean;
  onDeleteItem: () => void;
  migrateOpen: boolean;
  onCloseMigrate: () => void;
  migratePass: string;
  onMigratePassChange: (value: string) => void;
  migrateError: string | null;
  migrating: boolean;
  onMigrateSubmit: (event: FormEvent) => void;
}) {
  const { t } = useI18n();
  return (
    <>
      <Modal
        open={editor !== null}
        onClose={onCloseEditor}
        title={editor?.mode === 'edit' ? t('vaultModal.editTitle') : t('vaultModal.addTitle')}
        description={t('vaultModal.editorDesc')}
        width="max-w-xl"
        footer={
          <>
            <Button variant="ghost" onClick={onCloseEditor}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" form="vault-editor-form" loading={saving}>
              {editor?.mode === 'edit' ? t('vaultModal.saveChanges') : t('vaultModal.encryptSave')}
            </Button>
          </>
        }
      >
        {editor ? (
          <form id="vault-editor-form" className="space-y-4" onSubmit={onSaveItem}>
            <Field label={t('vaultModal.siteIdentity')} htmlFor="vault-identity">
              <Select
                id="vault-identity"
                value={editor.identityId}
                onChange={(event) => onIdentitySelectionChange(event.target.value)}
                disabled={editor.mode === 'edit'}
                required
              >
                {identities.map((identity) => (
                  <option key={identity.id} value={identity.id}>
                    {identity.label} · {identity.origin}
                  </option>
                ))}
              </Select>
            </Field>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label={t('vaultModal.label')} htmlFor="vault-label">
                <Input
                  id="vault-label"
                  value={editor.label}
                  onChange={(event) =>
                    onEditorChange({ ...editor, label: event.target.value, touchedLabel: true })
                  }
                  placeholder="GitHub"
                  required
                />
              </Field>
              <Field label={t('vaultModal.usernameOrAlias')} htmlFor="vault-username">
                <Input
                  id="vault-username"
                  value={editor.username}
                  onChange={(event) =>
                    onEditorChange({
                      ...editor,
                      username: event.target.value,
                      touchedUsername: true,
                    })
                  }
                  placeholder="github.k7m4q9@yourdomain.com"
                />
              </Field>
            </div>
            <Field label={t('vaultModal.password')} htmlFor="vault-password">
              <div className="flex gap-2">
                <Input
                  id="vault-password"
                  type="text"
                  value={editor.password}
                  onChange={(event) => onEditorChange({ ...editor, password: event.target.value })}
                  className="font-mono"
                  required
                />
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => onEditorChange({ ...editor, password: generatePassword(20) })}
                  className="shrink-0"
                >
                  {t('vaultModal.generate')}
                </Button>
              </div>
              <PasswordStrengthBar password={editor.password} />
            </Field>
            <Field
              label={t('vaultModal.website')}
              htmlFor="vault-url"
              hint={t('vaultModal.websiteHint')}
            >
              <Input
                id="vault-url"
                value={editor.url}
                onChange={(event) =>
                  onEditorChange({ ...editor, url: event.target.value, touchedUrl: true })
                }
                placeholder="https://github.com"
              />
            </Field>
            <Field
              label={t('vaultModal.notes')}
              htmlFor="vault-notes"
              hint={t('vaultModal.notesHint')}
            >
              <Textarea
                id="vault-notes"
                value={editor.notes}
                onChange={(event) => onEditorChange({ ...editor, notes: event.target.value })}
                placeholder={t('vaultModal.notesPlaceholder')}
              />
            </Field>
          </form>
        ) : null}
      </Modal>

      <ConfirmModal
        open={deleteFor !== null}
        onClose={onCloseDelete}
        onConfirm={onDeleteItem}
        title={t('vaultModal.deleteTitle')}
        description={t('vaultModal.deleteDesc')}
        confirmLabel={t('vaultModal.deleteConfirm')}
        loading={deleting}
      >
        {deleteFor?.plaintext ? (
          <div className="rounded-lg border border-edge bg-surface-sunken p-3">
            <div className="text-sm font-medium text-fg-primary">{deleteFor.plaintext.label}</div>
            <div className="mt-1 font-mono text-xs text-fg-subtle">
              {deleteFor.plaintext.username}
            </div>
          </div>
        ) : null}
      </ConfirmModal>

      <Modal
        open={migrateOpen}
        onClose={onCloseMigrate}
        title={t('vaultModal.migrateTitle')}
        description={t('vaultModal.migrateDesc')}
        footer={
          <>
            <Button variant="ghost" onClick={onCloseMigrate}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" form="kdf-migrate-form" loading={migrating}>
              <LockIcon className="h-4 w-4" />
              {t('vaultModal.migrateConfirm')}
            </Button>
          </>
        }
      >
        <form id="kdf-migrate-form" className="space-y-4" onSubmit={onMigrateSubmit}>
          <Field
            label={t('vaultModal.migratePassLabel')}
            htmlFor="kdf-migrate-pass"
            error={migrateError}
            hint={t('vaultModal.migratePassHint')}
          >
            <PasswordInput
              id="kdf-migrate-pass"
              value={migratePass}
              onChange={(event) => onMigratePassChange(event.target.value)}
              placeholder={t('vaultModal.migratePassPlaceholder')}
              autoComplete="current-password"
              autoFocus
              required
            />
          </Field>
        </form>
      </Modal>
    </>
  );
}
