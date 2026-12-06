import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { createArgon2idVaultKdf, createVaultCheck, deriveVaultKey } from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useRouter } from '../lib/router';
import { useSession } from '../lib/session';
import {
  SETUP_FIELD_ERROR_MAP, createInitialSetupValues, evaluateSetupMailReadiness,
  formatActionableSetupError, resolveSetupEmailAndDomain, validateOneStepSetup,
  validateResumeSetup, type SetupFieldKey, type SetupFormValues,
} from '../lib/setup-validation';
import { useToast } from '../lib/toast';
import { useVault } from '../lib/vault';
import { SetupHero } from '../components/setup-hero';
import { SetupOneStepForm } from '../components/setup/setup-one-step-form';
import { SetupResumeForm } from '../components/setup/setup-resume-form';
import { SetupAlreadyInitializedView, SetupCompletedView } from '../components/setup/setup-status-views';
import { Badge, Callout, Card, StandaloneLayout } from '../components/ui';

async function deriveVaultPayload(vaultPass: string) {
  const kdf = createArgon2idVaultKdf();
  const key = await deriveVaultKey(vaultPass, kdf);
  return { kdf, key, check: await createVaultCheck(key) };
}

export function SetupPage() {
  const { t } = useI18n();
  const { session, setSession, updateSetup, refresh } = useSession();
  const { applyUnlockedKey } = useVault();
  const { navigate } = useRouter();
  const toast = useToast();

  const defaultDomain = session?.setup.domain || session?.setup.suggestedDomain || '';
  const [values, setValues] = useState<SetupFormValues>(() => createInitialSetupValues(defaultDomain));
  const [domainTouched, setDomainTouched] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<SetupFieldKey, string>>>({});
  const [busy, setBusy] = useState(false);
  const errorSummaryRef = useRef<HTMLDivElement | null>(null);

  const alreadyInitialized = Boolean(session?.setup.ownerCreated && !session.authenticated);
  const needsPartialFinish = Boolean(session?.setup.ownerCreated && session.authenticated && !session.setup.completed);
  const completed = Boolean(session?.setup.completed);

  useEffect(() => {
    if (!domainTouched && defaultDomain) setValues((prev) => ({ ...prev, domainInput: defaultDomain }));
  }, [defaultDomain, domainTouched]);

  const { cleanedDomain, prefixMode, resolvedEmail } = useMemo(
    () => resolveSetupEmailAndDomain({ defaultDomain, ...values }),
    [defaultDomain, values],
  );
  const mailReadiness = useMemo(
    () => evaluateSetupMailReadiness({ domain: cleanedDomain, email: resolvedEmail }),
    [cleanedDomain, resolvedEmail],
  );

  const failValidation = (message: string, field?: SetupFieldKey, openAdvanced = false) => {
    setError(message);
    setFieldErrors(field ? { [field]: message } : {});
    if (openAdvanced) setAdvancedOpen(true);
    requestAnimationFrame(() => errorSummaryRef.current?.focus());
  };

  const handleFieldChange = <K extends keyof SetupFormValues>(key: K, value: SetupFormValues[K]) => {
    const errKey = SETUP_FIELD_ERROR_MAP[key];
    if (errKey) {
      setFieldErrors((prev) => (prev[errKey] ? { ...prev, [errKey]: undefined } : prev));
    }
    if (key === 'domainInput') setDomainTouched(true);
    setValues((prev) => {
      const next = { ...prev, [key]: value };
      if (key === 'useCustomEmail' && value === true && !prev.fullEmail && cleanedDomain) {
        next.fullEmail = `${prev.emailPrefix.trim() || 'admin'}@${cleanedDomain}`;
      }
      return next;
    });
  };

  const submitOneStep = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setFieldErrors({});
    const validation = validateOneStepSetup({ defaultDomain, ...values });
    if (!validation.ok) {
      failValidation(t(validation.issue.messageKey), validation.issue.field, Boolean(validation.issue.openAdvanced));
      return;
    }
    setBusy(true);
    try {
      const { kdf, key, check } = await deriveVaultPayload(validation.value.vaultPass);
      const result = await api.createOwner({
        email: validation.value.email, secret: validation.value.secret,
        domain: validation.value.domain, vault: { kdf, check }, complete: true,
      });
      setSession(result.session);
      applyUnlockedKey(key, kdf, result.session.owner?.id ?? null);
      setValues((prev) => ({ ...prev, secret: '', confirmSecret: '', vaultMaster: '', confirmVaultMaster: '' }));
      toast.push(t('setup.toastReady'), 'success');
      navigate('/', { replace: true });
    } catch (cause) {
      failValidation(formatActionableSetupError(cause).message);
    } finally {
      setBusy(false);
    }
  };

  const submitResumeFinish = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setFieldErrors({});
    const needDomain = !session?.setup.domain;
    const needVault = !session?.setup.vaultConfigured;
    const validation = validateResumeSetup({
      needDomain,
      existingDomain: session?.setup.domain,
      domainInput: values.domainInput,
      needVault,
      vaultMaster: values.vaultMaster,
      confirmVaultMaster: values.confirmVaultMaster,
    });
    if (!validation.ok) {
      failValidation(t(validation.issue.messageKey), validation.issue.field);
      return;
    }
    setBusy(true);
    try {
      if (needDomain && validation.value.targetDomain) {
        updateSetup((await api.configureDomain(validation.value.targetDomain)).setup);
      }
      if (needVault && validation.value.vaultPass) {
        const { kdf, key, check } = await deriveVaultPayload(validation.value.vaultPass);
        const res = await api.configureVault(kdf, check);
        applyUnlockedKey(key, kdf, session?.owner?.id ?? null);
        updateSetup(res.setup);
      }
      updateSetup((await api.completeSetup()).setup);
      await refresh();
      toast.push(t('setup.toastReady'), 'success');
      navigate('/', { replace: true });
    } catch (cause) {
      failValidation(formatActionableSetupError(cause).message);
    } finally {
      setBusy(false);
    }
  };

  if (alreadyInitialized) return <SetupAlreadyInitializedView />;

  return (
    <StandaloneLayout centered={false}>
      <div className="mx-auto w-full max-w-[520px] space-y-6 pb-8">
        <SetupHero />
        <Card className="animate-rise overflow-hidden">
          <div className="border-b border-edge-subtle px-5 py-4 sm:px-6">
            <div className="flex items-center justify-between gap-3">
              <h2 className="font-display text-xl text-fg-primary">
                {completed ? t('setup.allSetTitle') : needsPartialFinish ? t('setup.resumeTitle') : t('setup.quickTitle')}
              </h2>
              <Badge tone="brass">{completed ? t('setup.stepDone') : t('setup.quickBadge')}</Badge>
            </div>
            {!completed ? (
              <p className="mt-1.5 text-xs leading-relaxed text-fg-muted text-pretty">
                {needsPartialFinish ? t('setup.resumeDesc') : t('setup.quickDesc')}
              </p>
            ) : null}
          </div>
          <div className="px-5 py-5 sm:px-6">
            {error ? (
              <div ref={errorSummaryRef} tabIndex={-1} role="alert" className="mb-4 rounded-xl focus:outline-none focus:ring-2 focus:ring-coral-300/60">
                <Callout tone="danger">{error}</Callout>
              </div>
            ) : null}
            {completed ? (
              <SetupCompletedView onOpenOverview={() => navigate('/')} />
            ) : needsPartialFinish ? (
              <SetupResumeForm
                needDomain={!session?.setup.domain}
                needVault={!session?.setup.vaultConfigured}
                domainInput={values.domainInput}
                vaultMaster={values.vaultMaster}
                confirmVaultMaster={values.confirmVaultMaster}
                fieldErrors={fieldErrors}
                busy={busy}
                onDomainChange={(val) => handleFieldChange('domainInput', val)}
                onVaultMasterChange={(val) => handleFieldChange('vaultMaster', val)}
                onConfirmVaultMasterChange={(val) => handleFieldChange('confirmVaultMaster', val)}
                onSubmit={submitResumeFinish}
              />
            ) : (
              <SetupOneStepForm
                defaultDomain={defaultDomain}
                cleanedDomain={cleanedDomain}
                prefixMode={prefixMode}
                values={values}
                advancedOpen={advancedOpen}
                fieldErrors={fieldErrors}
                mailReadinessAdvisory={mailReadiness.mailReadiness === 'external_owner_email' ? mailReadiness.advisory : null}
                busy={busy}
                onFieldChange={handleFieldChange}
                onToggleAdvanced={() => setAdvancedOpen((v) => !v)}
                onSubmit={submitOneStep}
              />
            )}
          </div>
        </Card>
      </div>
    </StandaloneLayout>
  );
}
