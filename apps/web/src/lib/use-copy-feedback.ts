import { useCallback, useEffect, useRef, useState } from 'react';
import { copyToClipboard } from '@clavis/shared/browser';
import { scheduleClipboardClear } from './format';
import { useI18n } from './i18n';
import { useToast } from './toast';

export interface CopyFeedbackOptions {
  key?: string;
  sensitive?: boolean;
  toastMessage?: string;
  errorMessage?: string;
  resetMs?: number;
  onCopied?: () => void;
}

/**
 * Shared clipboard copy + temporary copied state + toast + optional sensitive
 * clipboard clear hook used by CopyButton, Mail list OTP pills, and Mail detail OTP banner.
 */
export function useCopyFeedback(defaultResetMs = 1600) {
  const { t } = useI18n();
  const toast = useToast();
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const copy = useCallback(
    async (value: string, options: CopyFeedbackOptions = {}): Promise<boolean> => {
      const marker = options.key ?? 'default';
      try {
        await copyToClipboard(value);
        if (options.sensitive) scheduleClipboardClear();
        setCopiedKey(marker);
        const baseMessage = options.toastMessage ?? t('common.copiedToClipboard');
        toast.push(baseMessage, 'success');
        options.onCopied?.();
        if (timerRef.current !== null) window.clearTimeout(timerRef.current);
        timerRef.current = window.setTimeout(() => {
          setCopiedKey((curr) => (curr === marker ? null : curr));
          timerRef.current = null;
        }, options.resetMs ?? defaultResetMs);
        return true;
      } catch {
        toast.push(options.errorMessage ?? t('common.clipboardError'), 'error');
        return false;
      }
    },
    [defaultResetMs, t, toast],
  );

  return {
    copied: copiedKey !== null,
    copiedKey,
    isCopied: (key = 'default') => copiedKey === key,
    copy,
  };
}
