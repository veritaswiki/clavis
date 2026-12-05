import { Component, type ErrorInfo, type ReactNode } from 'react';
import { RefreshIcon, ShieldAlertIcon } from '../icons';
import { Button } from './button';

export interface ErrorBoundaryProps {
  children: ReactNode;
  resetKey?: string | number;
  maxRetries?: number;
  title?: string;
  description?: string;
  onError?: (error: Error, info: ErrorInfo) => void;
  fallback?: (props: {
    error: Error;
    retryCount: number;
    canRetry: boolean;
    reset: () => void;
  }) => ReactNode;
}

interface ErrorBoundaryState {
  error: Error | null;
  retryCount: number;
  showDetails: boolean;
}

/**
 * Graceful-degradation React Error Boundary with bounded retries (prevents
 * infinite crash loops) and progressive disclosure for diagnostic details.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = {
    error: null,
    retryCount: 0,
    showDetails: false,
  };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return { error };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    this.props.onError?.(error, info);
  }

  override componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error !== null) {
      this.setState({ error: null, retryCount: 0, showDetails: false });
    }
  }

  handleReset = (): void => {
    const maxRetries = this.props.maxRetries ?? 3;
    if (this.state.retryCount >= maxRetries) return;
    this.setState((prev) => ({
      error: null,
      retryCount: prev.retryCount + 1,
      showDetails: false,
    }));
  };

  handleReload = (): void => {
    if (typeof window !== 'undefined') {
      window.location.reload();
    }
  };

  override render(): ReactNode {
    const { error, retryCount, showDetails } = this.state;
    if (!error) return this.props.children;

    const maxRetries = this.props.maxRetries ?? 3;
    const canRetry = retryCount < maxRetries;

    if (this.props.fallback) {
      return this.props.fallback({
        error,
        retryCount,
        canRetry,
        reset: this.handleReset,
      });
    }

    return (
      <div
        role="alert"
        className="surface-card animate-rise mx-auto my-6 max-w-lg rounded-2xl border border-coral-400/30 p-6"
      >
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-coral-400/30 bg-coral-500/10 text-coral-300">
            <ShieldAlertIcon className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <h2 className="font-display text-lg text-fg-primary">
              {this.props.title ?? 'This view encountered an unexpected error'}
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-fg-muted">
              {this.props.description ??
                'Your vault keys and local data remain safe. Try recovering this panel or reload the page.'}
            </p>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          {canRetry ? (
            <Button type="button" size="sm" onClick={this.handleReset}>
              <RefreshIcon className="h-3.5 w-3.5" />
              Retry view
            </Button>
          ) : null}
          <Button type="button" variant="secondary" size="sm" onClick={this.handleReload}>
            Reload app
          </Button>
          <button
            type="button"
            onClick={() => this.setState((prev) => ({ showDetails: !prev.showDetails }))}
            className="ml-auto rounded-md px-2 py-1 text-[11px] text-fg-subtle transition-colors duration-150 hover:bg-surface-hover hover:text-fg-secondary"
            aria-expanded={showDetails}
          >
            {showDetails ? 'Hide details' : 'Technical details'}
          </button>
        </div>

        {showDetails ? (
          <pre className="mt-3 max-h-36 overflow-auto rounded-lg border border-edge bg-surface-sunken p-3 font-mono text-[11px] text-coral-200">
            {error.message || 'Unknown render error'}
          </pre>
        ) : null}
      </div>
    );
  }
}
