import {
  useId,
  useRef,
  type FormEvent,
  type ReactNode,
  type RefObject,
} from 'react';
import { createPortal } from 'react-dom';
import { useI18n } from '../lib/i18n';
import { useDismissibleLayer } from '../lib/use-dismissible-layer';
import { XIcon } from './icons';
import { Button, buttonClass, cn } from './ui';

export function Modal({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  form,
  width = 'max-w-lg',
  initialFocusRef,
  dismissible = true,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: ReactNode;
  footer?: ReactNode;
  form?: {
    id: string;
    onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  };
  width?: string;
  initialFocusRef?: RefObject<HTMLElement | null>;
  dismissible?: boolean;
}) {
  const { t } = useI18n();
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement | null>(null);

  const {
    rendered,
    closing,
    dragOffset: sheetY,
    dragging: sheetDragging,
    dismissedByDrag,
    backdropOpacity,
    pointerHandlers,
  } = useDismissibleLayer({
    open,
    onClose,
    dismissible,
    containerRef: dialogRef,
    initialFocusRef,
    axis: 'y',
    canDrag: () => typeof window !== 'undefined' && window.innerWidth < 640,
    ignoreTargetSelector: 'button, a, input, textarea, select',
    rubberBandFactor: 0.22,
    distanceThreshold: 96,
    velocityDistanceThreshold: 36,
    velocityThreshold: 0.45,
    dismissOffset: () => (typeof window !== 'undefined' ? window.innerHeight : 640),
    backdropFadeDivisor: 320,
  });

  if (!rendered) return null;
  const isMobile = typeof window !== 'undefined' && window.innerWidth < 640;
  const useDragTransform = sheetDragging || sheetY !== 0 || dismissedByDrag;

  const content = (
    <>
      <div className="px-5 py-5">{children}</div>
      {footer ? (
        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-edge-subtle px-5 py-4">
          {footer}
        </div>
      ) : null}
    </>
  );

  const modalTree = (
    <div
      className="fixed inset-0 z-[70] flex items-end justify-center p-0 sm:items-center sm:p-4"
      data-state={closing ? 'closing' : 'open'}
    >
      <div
        className={cn(
          'absolute inset-0 bg-surface-overlay backdrop-blur-[4px]',
          closing ? 'animate-fade-out' : 'animate-fade',
        )}
        style={backdropOpacity !== undefined ? { opacity: backdropOpacity } : undefined}
        onClick={() => {
          if (dismissible) onClose();
        }}
        aria-hidden="true"
      />
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        style={
          useDragTransform
            ? {
                transform: `translate3d(0, ${sheetY}px, 0)`,
                transition: sheetDragging
                  ? 'none'
                  : dismissedByDrag
                    ? 'transform 155ms var(--ease-exit)'
                    : 'transform 220ms var(--ease-apple)',
              }
            : undefined
        }
        className={cn(
          'surface-modal relative max-h-[92vh] w-full overflow-y-auto overscroll-contain rounded-t-xl border pb-[env(safe-area-inset-bottom)] focus:outline-none sm:rounded-xl sm:pb-0',
          dismissedByDrag
            ? ''
            : closing
              ? isMobile
                ? 'animate-sheet-out'
                : 'animate-rise-out'
              : isMobile
                ? 'animate-sheet-in'
                : 'animate-rise',
          width,
        )}
      >
        <div
          className="flex justify-center pt-2.5 pb-0.5 sm:hidden"
          {...pointerHandlers}
          style={{ touchAction: 'none' }}
          aria-hidden="true"
        >
          <div className="h-1 w-9 rounded-full bg-surface-active" />
        </div>
        <div
          className="flex items-start justify-between gap-4 border-b border-edge-subtle px-5 py-4"
          {...pointerHandlers}
          style={isMobile ? { touchAction: 'none' } : undefined}
        >
          <div>
            <h2 id={titleId} className="font-display text-xl tracking-tight text-fg-primary text-balance">
              {title}
            </h2>
            {description ? <p className="mt-1 text-sm text-fg-muted text-pretty">{description}</p> : null}
          </div>
          <button
            type="button"
            data-close-icon="true"
            disabled={!dismissible}
            onClick={() => {
              if (dismissible) onClose();
            }}
            className="flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center rounded-lg text-fg-subtle transition-[background-color,color,transform] duration-150 hover:bg-surface-hover hover:text-fg-primary active:scale-90 disabled:pointer-events-none disabled:opacity-40"
            aria-label={t('common.close')}
          >
            <XIcon className="h-4 w-4" />
          </button>
        </div>
        {form ? (
          <form id={form.id} onSubmit={form.onSubmit}>
            {content}
          </form>
        ) : (
          content
        )}
      </div>
    </div>
  );

  return typeof document !== 'undefined' && document.body
    ? createPortal(modalTree, document.body)
    : modalTree;
}

/**
 * Standardized confirmation modal for irreversible or access-cutting actions.
 * Always focuses the safe Cancel action by default so accidental Enter never triggers loss.
 */
export function ConfirmModal({
  open,
  onClose,
  onConfirm,
  title,
  description,
  confirmLabel,
  cancelLabel,
  tone = 'danger',
  loading = false,
  children,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void | Promise<void>;
  title: string;
  description: string;
  confirmLabel: string;
  cancelLabel?: string;
  tone?: 'danger' | 'primary';
  loading?: boolean;
  children?: ReactNode;
}) {
  const { t } = useI18n();
  const cancelRef = useRef<HTMLButtonElement | null>(null);
  const safeClose = () => {
    if (!loading) onClose();
  };
  return (
    <Modal
      open={open}
      onClose={safeClose}
      dismissible={!loading}
      title={title}
      description={description}
      initialFocusRef={cancelRef}
      width="max-w-md"
      footer={
        <>
          <button
            ref={cancelRef}
            type="button"
            onClick={safeClose}
            disabled={loading}
            className={buttonClass('secondary', 'md')}
          >
            {cancelLabel ?? t('common.cancel')}
          </button>
          <Button
            variant={tone === 'danger' ? 'danger' : 'primary'}
            onClick={() => void onConfirm()}
            loading={loading}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {children}
    </Modal>
  );
}
