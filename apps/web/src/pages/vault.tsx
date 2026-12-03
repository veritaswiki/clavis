import { useI18n } from '../lib/i18n';
import { Link } from '../lib/router';
import { useToast } from '../lib/toast';
import {
  ArrowRightIcon,
  KeyIcon,
  LockIcon,
  PlusIcon,
  ShieldIcon,
  UnlockIcon,
  VaultIcon,
} from '../components/icons';
import { VaultItemRow } from '../components/vault-item-row';
import { VaultModals, VaultUnlockView } from '../components/vault-modals';
import {
  Badge,
  Button,
  Callout,
  Card,
  EmptyState,
  PageHeader,
  SearchInput,
  Skeleton,
  SkeletonRow,
  Stat,
  buttonClass,
} from '../components/ui';
import { useVaultPage } from './use-vault-page';

export function VaultPage() {
  const { t } = useI18n();
  const toast = useToast();
  const {
    kdf,
    activeKdf,
    bridgeSymmetricKey,
    unlocked,
    lock,
    autoLockMinutes,
    identities,
    items,
    filtered,
    errorCount,
    loading,
    vaultConfigured,
    unlockPass,
    setUnlockPass,
    unlocking,
    unlockError,
    setUnlockError,
    unlockVault,
    search,
    setSearch,
    revealed,
    toggleReveal,
    editor,
    setEditor,
    saving,
    openCreate,
    openEdit,
    handleIdentitySelectionChange,
    saveItem,
    deleteFor,
    setDeleteFor,
    deleting,
    deleteItem,
    migrateOpen,
    setMigrateOpen,
    migratePass,
    setMigratePass,
    migrateError,
    setMigrateError,
    migrating,
    handleMigrateToArgon2id,
  } = useVaultPage();

  if (loading) {
    return (
      <div className="space-y-6">
        <PageHeader eyebrow={t('vault.eyebrow')} title={t('vault.title')} />
        <div className="grid gap-3 sm:grid-cols-3">
          {[0, 1, 2].map((item) => (
            <Skeleton key={item} className="h-24 rounded-2xl" />
          ))}
        </div>
        <div className="space-y-2.5">
          {[0, 1, 2].map((item) => (
            <SkeletonRow key={item} />
          ))}
        </div>
      </div>
    );
  }

  if (!vaultConfigured) {
    return (
      <>
        <PageHeader eyebrow={t('vault.eyebrow')} title={t('vault.title')} />
        <EmptyState
          icon={<KeyIcon className="h-5 w-5" />}
          title={t('vault.notConfiguredTitle')}
          description={t('vault.notConfiguredDesc')}
          action={
            <Link to="/setup" className={buttonClass('primary', 'md')}>
              {t('vault.finishSetup')}
              <ArrowRightIcon className="h-4 w-4" />
            </Link>
          }
        />
      </>
    );
  }

  if (!unlocked) {
    return (
      <VaultUnlockView
        autoLockMinutes={autoLockMinutes}
        activeKdf={activeKdf}
        unlockPass={unlockPass}
        onUnlockPassChange={(value) => {
          setUnlockPass(value);
          if (unlockError) setUnlockError(null);
        }}
        unlockError={unlockError}
        unlocking={unlocking}
        onSubmit={unlockVault}
      />
    );
  }

  const vaultDescription =
    items.length === 1 && identities.length === 1
      ? t('vault.descOneOne')
      : t('vault.descMany', { items: items.length, aliases: identities.length });

  return (
    <>
      <PageHeader
        eyebrow={t('vault.eyebrow')}
        title={t('vault.title')}
        description={vaultDescription}
        actions={
          <>
            <Button
              variant="secondary"
              onClick={() => {
                lock();
                toast.push(t('shell.vaultLockedToast'), 'info');
              }}
            >
              <LockIcon className="h-4 w-4" />
              {t('vault.lockNow')}
            </Button>
            {identities.length > 0 ? (
              <Button onClick={openCreate}>
                <PlusIcon className="h-4 w-4" />
                {t('vault.addCredential')}
              </Button>
            ) : null}
          </>
        }
      />

      <div className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Stat label={t('vault.statItems')} value={items.length} icon={<VaultIcon className="h-4 w-4" />} />
        <Stat label={t('vault.statAliases')} value={identities.length} icon={<KeyIcon className="h-4 w-4" />} />
        <Stat
          label={t('vault.statEncryption')}
          value={<span className="font-mono text-xl text-brass-200">{activeKdf?.name ?? 'Argon2id'}</span>}
          hint={bridgeSymmetricKey ? t('vault.statBridgeActive') : 'AES-256-GCM'}
          icon={<ShieldIcon className="h-4 w-4" />}
        />
        <Stat
          label={t('vault.statAutoLock')}
          value={t('vault.statAutoLockVal', { minutes: autoLockMinutes })}
          hint={t('vault.statInactivity')}
          icon={<LockIcon className="h-4 w-4" />}
        />
      </div>

      {errorCount > 0 ? (
        <div className="mb-5">
          <Callout
            tone="warning"
            title={
              errorCount === 1
                ? t('vault.attentionOne')
                : t('vault.attentionMany', { count: errorCount })
            }
          >
            {t('vault.attentionPrefix')}
            <Link to="/settings" className="underline decoration-current/40 underline-offset-4">
              {t('vault.attentionLink')}
            </Link>
            {t('vault.attentionSuffix')}
          </Callout>
        </div>
      ) : null}

      {kdf?.name === 'PBKDF2-SHA256' ? (
        <div className="mb-5">
          <Callout tone="info" title={t('vault.upgradeTitle')}>
            <div className="mt-1 flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs leading-relaxed text-fg-muted">{t('vault.upgradeDesc')}</p>
              <Button size="sm" variant="secondary" onClick={() => setMigrateOpen(true)}>
                {t('vault.upgradeBtn')}
              </Button>
            </div>
          </Callout>
        </div>
      ) : null}

      {items.length > 0 ? (
        <Card className="mb-5 flex flex-col gap-3 p-2.5 sm:flex-row sm:items-center">
          <SearchInput
            value={search}
            onChange={setSearch}
            placeholder={t('vault.searchPlaceholder')}
            aria-label={t('vault.searchAria')}
          />
          <Badge tone="green" className="self-start sm:self-center">
            <UnlockIcon className="h-3 w-3" />
            {t('vault.unlockedInMemory')}
          </Badge>
        </Card>
      ) : null}

      {identities.length === 0 ? (
        <EmptyState
          icon={<KeyIcon className="h-5 w-5" />}
          title={t('vault.createAliasFirstTitle')}
          description={t('vault.createAliasFirstDesc')}
          action={
            <Link to="/" className={buttonClass('primary', 'md')}>
              {t('vault.createAliasBtn')}
            </Link>
          }
        />
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={<VaultIcon className="h-5 w-5" />}
          title={items.length === 0 ? t('vault.emptyTitle') : t('vault.noMatchTitle')}
          description={items.length === 0 ? t('vault.emptyDesc') : t('vault.noMatchDesc')}
          action={
            items.length === 0 ? (
              <Button onClick={openCreate}>
                <PlusIcon className="h-4 w-4" />
                {t('vault.addCredential')}
              </Button>
            ) : (
              <Button variant="secondary" size="sm" onClick={() => setSearch('')}>
                {t('vault.clearSearch')}
              </Button>
            )
          }
        />
      ) : (
        <div className="space-y-2.5">
          {filtered.map((entry) => (
            <VaultItemRow
              key={entry.item.id}
              entry={entry}
              isRevealed={revealed.has(entry.item.id)}
              onToggleReveal={toggleReveal}
              onEdit={openEdit}
              onDelete={setDeleteFor}
            />
          ))}
        </div>
      )}

      <VaultModals
        identities={identities}
        editor={editor}
        onEditorChange={setEditor}
        onIdentitySelectionChange={handleIdentitySelectionChange}
        onCloseEditor={() => setEditor(null)}
        saving={saving}
        onSaveItem={saveItem}
        deleteFor={deleteFor}
        onCloseDelete={() => setDeleteFor(null)}
        deleting={deleting}
        onDeleteItem={deleteItem}
        migrateOpen={migrateOpen}
        onCloseMigrate={() => {
          setMigrateOpen(false);
          setMigrateError(null);
          setMigratePass('');
        }}
        migratePass={migratePass}
        onMigratePassChange={(value) => {
          setMigratePass(value);
          if (migrateError) setMigrateError(null);
        }}
        migrateError={migrateError}
        migrating={migrating}
        onMigrateSubmit={handleMigrateToArgon2id}
      />
    </>
  );
}
