import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  errorMessage,
  generatePassword,
  prepareVaultKdfMigration,
  type IdentityDTO,
  type VaultKdf,
} from '@clavis/shared';
import { ApiError, api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useRealtime } from '../lib/realtime';
import { Link } from '../lib/router';
import { useToast } from '../lib/toast';
import { useVault } from '../lib/vault';
import {
  createBrowserRevisionStore,
  createIdentitySyncQueue,
  saveVaultCredential,
  syncAllVaultIdentities,
  type DecryptedVaultItem,
  type VaultEditorState,
} from '../lib/vault-sync';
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
  Stat,
  buttonClass,
} from '../components/ui';

export function VaultPage() {
  const { t } = useI18n();
  const { key, kdf, accountId, bridgeSymmetricKey, unlocked, unlock, lock, applyMigratedKey, autoLockMinutes } =
    useVault();
  const toast = useToast();
  const [identities, setIdentities] = useState<IdentityDTO[]>([]);
  const [items, setItems] = useState<DecryptedVaultItem[]>([]);
  const [vaultRevision, setVaultRevision] = useState<number>(0);
  const [serverKdf, setServerKdf] = useState<VaultKdf | null>(null);
  const [loading, setLoading] = useState(true);
  const [vaultConfigured, setVaultConfigured] = useState(true);
  const [unlockPass, setUnlockPass] = useState('');
  const [unlocking, setUnlocking] = useState(false);
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [revealed, setRevealed] = useState<Set<string>>(new Set());
  const [editor, setEditor] = useState<VaultEditorState | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleteFor, setDeleteFor] = useState<DecryptedVaultItem | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [migrateOpen, setMigrateOpen] = useState(false);
  const [migratePass, setMigratePass] = useState('');
  const [migrateError, setMigrateError] = useState<string | null>(null);
  const [migrating, setMigrating] = useState(false);

  const revisionsRef = useRef<Record<string, number>>({});
  const loadedIdentitiesRef = useRef<Set<string>>(new Set());
  const backfilledIdsRef = useRef<Set<string>>(new Set());
  const enqueueIdentityRef = useRef(createIdentitySyncQueue());
  const revealTimersRef = useRef(new Map<string, number>());
  const itemsRef = useRef<DecryptedVaultItem[]>([]);
  itemsRef.current = items;

  // Clear decrypted items, revealed passwords, and open modals whenever the vault locks
  useEffect(() => {
    if (!unlocked) {
      setRevealed(new Set());
      for (const timer of revealTimersRef.current.values()) window.clearTimeout(timer);
      revealTimersRef.current.clear();
      setItems([]);
      itemsRef.current = [];
      loadedIdentitiesRef.current.clear();
      setEditor(null);
      setDeleteFor(null);
      setMigrateOpen(false);
      setMigratePass('');
      setMigrateError(null);
    }
  }, [unlocked]);

  useEffect(() => {
    const timers = revealTimersRef.current;
    return () => {
      for (const timer of timers.values()) window.clearTimeout(timer);
      timers.clear();
    };
  }, []);

  const revisionStore = useMemo(
    () => createBrowserRevisionStore(accountId, revisionsRef.current),
    [accountId],
  );

  const loadIdentities = useCallback(async () => {
    try {
      const [identityResult, keyResult] = await Promise.allSettled([
        api.listIdentities(),
        api.getVaultKey(),
      ]);
      if (identityResult.status === 'fulfilled') setIdentities(identityResult.value.items);
      else toast.push(errorMessage(identityResult.reason), 'error');
      if (keyResult.status === 'rejected') {
        if (keyResult.reason instanceof ApiError && keyResult.reason.status === 404) {
          setVaultConfigured(false);
        } else {
          toast.push(errorMessage(keyResult.reason), 'error');
        }
      } else {
        setVaultConfigured(true);
        setServerKdf(keyResult.value.kdf);
      }
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void loadIdentities();
  }, [loadIdentities]);

  const loadItems = useCallback(
    async (cryptoKey: CryptoKey, options: { full?: boolean } = {}) => {
      try {
        const result = await syncAllVaultIdentities({
          cryptoKey,
          identities,
          existingItems: itemsRef.current,
          accountId,
          bridgeSymmetricKey,
          full: options.full,
          loadedIdentities: loadedIdentitiesRef.current,
          backfilledIds: backfilledIdsRef.current,
          revisions: revisionStore,
          enqueueIdentity: enqueueIdentityRef.current,
        });
        setVaultRevision(result.maxRevision);
        setItems(result.items);
      } catch (error) {
        toast.push(errorMessage(error), 'error');
      }
    },
    [identities, accountId, bridgeSymmetricKey, revisionStore, toast],
  );

  useEffect(() => {
    if (key) void loadItems(key, { full: true });
  }, [key, loadItems]);

  useEffect(() => {
    if (!key) return;
    const onOnline = () => {
      void loadItems(key);
    };
    window.addEventListener('online', onOnline);
    return () => window.removeEventListener('online', onOnline);
  }, [key, loadItems]);

  useRealtime(
    (event) => {
      if (!key) return;
      if (event.type === 'vault.changed' || event.type === 'ready') {
        void loadItems(key);
      }
    },
    unlocked,
  );

  const unlockVault = async (event: FormEvent) => {
    event.preventDefault();
    setUnlockError(null);
    setUnlocking(true);
    try {
      await unlock(unlockPass);
      setUnlockPass('');
      toast.push(t('vault.toastUnlocked'), 'success');
    } catch (error) {
      if (error instanceof ApiError && error.status === 404) {
        setVaultConfigured(false);
        setUnlockError(t('vault.errNotConfigured'));
      } else {
        setUnlockError(errorMessage(error, t('vault.errCouldNotUnlock')));
      }
    } finally {
      setUnlocking(false);
    }
  };

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return items;
    return items.filter((entry) => {
      const values = [
        entry.plaintext?.label,
        entry.plaintext?.username,
        entry.plaintext?.url,
        entry.identity.label,
        entry.identity.site,
      ];
      return values.some((value) => value?.toLowerCase().includes(needle));
    });
  }, [items, search]);

  const errorCount = useMemo(() => items.filter((entry) => entry.error).length, [items]);

  // Smart create: auto-fills label, username (alias), and website from the chosen identity
  const openCreate = () => {
    const first = identities.find((identity) => identity.status === 'active') ?? identities[0];
    setEditor({
      mode: 'create',
      id: '',
      identityId: first?.id ?? '',
      label: first?.label ?? '',
      username: first?.alias ?? '',
      password: generatePassword(20),
      url: first?.origin ?? '',
      notes: '',
      touchedLabel: false,
      touchedUsername: false,
      touchedUrl: false,
    });
  };

  const handleIdentitySelectionChange = (nextIdentityId: string) => {
    if (!editor) return;
    const target = identities.find((i) => i.id === nextIdentityId);
    setEditor({
      ...editor,
      identityId: nextIdentityId,
      label: !editor.touchedLabel && target ? target.label : editor.label,
      username: !editor.touchedUsername && target ? target.alias : editor.username,
      url: !editor.touchedUrl && target ? target.origin : editor.url,
    });
  };

  const openEdit = (entry: DecryptedVaultItem) => {
    if (!entry.plaintext) return;
    setEditor({
      mode: 'edit',
      id: entry.item.id,
      identityId: entry.identity.id,
      baseRevision: entry.item.revision,
      label: entry.plaintext.label,
      username: entry.plaintext.username,
      password: entry.plaintext.password,
      url: entry.plaintext.url ?? '',
      notes: entry.plaintext.notes ?? '',
      touchedLabel: true,
      touchedUsername: true,
      touchedUrl: true,
    });
  };

  const saveItem = async (event: FormEvent) => {
    event.preventDefault();
    if (!editor || !key) return;
    setSaving(true);
    try {
      const { syncedToMobile } = await saveVaultCredential({
        editor,
        key,
        accountId,
        bridgeSymmetricKey,
        identities,
        fallbackOrigin: window.location.origin,
      });
      if (editor.mode === 'create') {
        setIdentities((current) =>
          current.map((identity) =>
            identity.id === editor.identityId
              ? { ...identity, vaultItemCount: identity.vaultItemCount + 1 }
              : identity,
          ),
        );
        toast.push(
          syncedToMobile ? t('vault.toastCreatedSynced') : t('vault.toastCreated'),
          'success',
        );
      } else {
        toast.push(t('vault.toastUpdated'), 'success');
      }
      setEditor(null);
      await loadItems(key);
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        if (error.code === 'bridge_reconciliation_required') {
          toast.push(error.message, 'error');
        } else {
          toast.push(t('vault.toastConflictReloaded'), 'error');
        }
        await loadItems(key);
      } else {
        toast.push(errorMessage(error), 'error');
      }
    } finally {
      setSaving(false);
    }
  };

  const deleteItem = async () => {
    if (!deleteFor || !key) return;
    setDeleting(true);
    try {
      await api.deleteVaultItem(deleteFor.item.id, deleteFor.identity.id, deleteFor.item.revision);
      setIdentities((current) =>
        current.map((identity) =>
          identity.id === deleteFor.identity.id
            ? { ...identity, vaultItemCount: Math.max(0, identity.vaultItemCount - 1) }
            : identity,
        ),
      );
      toast.push(t('vault.toastDeleted'), 'success');
      setDeleteFor(null);
      await loadItems(key);
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        toast.push(t('vault.toastDeleteConflict'), 'error');
        setDeleteFor(null);
        await loadItems(key);
      } else {
        toast.push(errorMessage(error), 'error');
      }
    } finally {
      setDeleting(false);
    }
  };

  const handleMigrateToArgon2id = async (event: FormEvent) => {
    event.preventDefault();
    if (!key || !kdf || kdf.name === 'Argon2id') return;
    setMigrateError(null);
    if (migratePass.length < 8) {
      setMigrateError(t('vault.errMigratePass'));
      return;
    }
    if (items.some((entry) => !entry.plaintext)) {
      setMigrateError(t('vault.errMigrateResolve'));
      return;
    }
    setMigrating(true);
    try {
      const currentVaultKey = await api.getVaultKey();
      if (currentVaultKey.kdf.name === 'Argon2id') {
        setServerKdf(currentVaultKey.kdf);
        setMigrateOpen(false);
        return;
      }
      const prepared = await prepareVaultKdfMigration({
        passphrase: migratePass,
        currentKdf: currentVaultKey.kdf,
        currentCheck: currentVaultKey.check,
        accountId: accountId ?? currentVaultKey.accountId ?? null,
        items: items.map((entry) => ({
          id: entry.item.id,
          identityId: entry.identity.id,
          origin: entry.identity.origin,
          plaintext: entry.plaintext!,
        })),
        bridgeSymmetricKey,
      });
      await api.migrateVaultKdf({
        kdf: prepared.nextKdf,
        check: prepared.nextCheck,
        expectedRevision: vaultRevision,
        items: prepared.items,
        ...(prepared.bridgeKey ? { bridgeKey: prepared.bridgeKey } : {}),
      });
      applyMigratedKey(prepared.nextKey, prepared.nextKdf);
      setServerKdf(prepared.nextKdf);
      setMigratePass('');
      setMigrateError(null);
      setMigrateOpen(false);
      await loadItems(prepared.nextKey);
      toast.push(t('vault.toastMigrated'), 'success');
    } catch (error) {
      setMigrateError(errorMessage(error));
    } finally {
      setMigrating(false);
    }
  };

  const toggleReveal = (id: string) => {
    setRevealed((current) => {
      const next = new Set(current);
      const existingTimer = revealTimersRef.current.get(id);
      if (existingTimer !== undefined) {
        window.clearTimeout(existingTimer);
        revealTimersRef.current.delete(id);
      }
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
        const timer = window.setTimeout(() => {
          setRevealed((prev) => {
            const updated = new Set(prev);
            updated.delete(id);
            return updated;
          });
          revealTimersRef.current.delete(id);
        }, 30_000);
        revealTimersRef.current.set(id, timer);
      }
      return next;
    });
  };

  const activeKdf = kdf ?? serverKdf;

  if (loading) {
    return (
      <>
        <PageHeader eyebrow={t('vault.eyebrow')} title={t('vault.title')} />
        <div className="grid gap-3 sm:grid-cols-3">
          {[0, 1, 2].map((item) => (
            <Skeleton key={item} className="h-24" />
          ))}
        </div>
      </>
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
              <p className="text-xs leading-relaxed text-mist-400">{t('vault.upgradeDesc')}</p>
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
