import React, { ReactNode, Component } from 'react';

interface ErrorBoundaryProps {
  viewName?: string;
  resetKey?: string;
  children: ReactNode;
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

  componentDidUpdate(prevProps: ErrorBoundaryProps) {
    if (prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false, message: '' });
    }
  }

  render() {
    const { hasError, message } = this.state;
    const { viewName } = this.props;

    if (hasError) {
      return (
        <div className="flex flex-col items-center justify-center p-8 text-center">
          <h2 className="mb-2 text-lg font-semibold text-[var(--text-primary)]">
            {viewName ? `Error in ${viewName}` : 'Something went wrong'}
          </h2>
          <p className="mb-6 text-sm text-[var(--text-secondary)]">
            {message || 'An unexpected error occurred.'}
          </p>
          <button
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="rounded bg-[var(--status-err)] px-4 py-2 text-sm font-medium text-white hover:opacity-90"
          >
            Retry View
          </button>
        </div>
      );
    }

    return <>{this.props.children}</>;
  }
}
