import React, { ReactNode, Component } from 'react';
import { reportClientError } from '../lib/api';

interface ErrorBoundaryProps {
  viewName?: string;
  resetKey?: string;
  children: ReactNode;
  onOpenDiagnostics?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: unknown): Partial<ErrorBoundaryState> {
    return { hasError: true, message: String(error) };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo) {
    void reportClientError({
      component: this.props.viewName ?? "client_ui",
      action: "react_render_error",
      message: error?.message || String(error),
      detail: info?.componentStack ?? error?.stack ?? null,
      level: "error",
    });
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps) {
    if (prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false, message: '' });
    }
  }

  private handleRetry = () => {
    this.setState({ hasError: false, message: '' });
  };

  render() {
    const { hasError, message } = this.state;
    const { viewName, onOpenDiagnostics } = this.props;

    if (hasError) {
      return (
        <div className="flex min-h-[300px] items-center justify-center p-6">
          <div className="arena-glass flex w-full max-w-md flex-col items-center rounded-lg border border-[var(--border-subtle)] p-8 text-center shadow-xl">
            <h2 className="mb-2 text-lg font-semibold text-[var(--text-primary)]">
              {viewName ? `Error in ${viewName}` : 'Something went wrong'}
            </h2>
            <p className="mb-8 text-sm text-[var(--text-secondary)]">
              {message || 'An unexpected error occurred.'}
            </p>
            
            <div className="flex flex-col gap-3 w-full">
              <button
                onClick={this.handleRetry}
                className="w-full rounded bg-[var(--status-err)] px-4 py-2 text-sm font-medium text-white transition-opacity hover:opacity-90"
              >
                Retry View
              </button>

              {onOpenDiagnostics && (
                <button
                  onClick={onOpenDiagnostics}
                  className="w-full rounded border border-[var(--border-subtle)] bg-[var(--bg-surface-elevated)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-surface-hover)]"
                >
                  Open Diagnostics
                </button>
              )}
            </div>
          </div>
        </div>
      );
    }

    return <>{this.props.children}</>;
  }
}