import { Component, StrictMode, type ErrorInfo, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import './index.css';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

class ErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, message: '' };

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    const message =
      error instanceof Error && error.message ? error.message : 'Unexpected rendering error';
    return { hasError: true, message };
  }

  componentDidCatch(error: unknown, info: ErrorInfo): void {
    // Surface the failure in the browser console instead of rendering a blank page.
    console.error('SentinelOS dashboard render error', error, info.componentStack);
  }

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-ink-950 p-6 text-slate-100">
          <div className="panel max-w-lg p-6">
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-rose-300">
              Dashboard error
            </p>
            <h1 className="mt-2 text-xl font-semibold">Something went wrong while rendering</h1>
            <p className="mt-2 break-words text-sm text-slate-400">{this.state.message}</p>
            <button
              type="button"
              className="btn btn-primary mt-5"
              onClick={() => window.location.reload()}
            >
              Reload dashboard
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

const rootElement = document.getElementById('root');
if (!rootElement) {
  throw new Error('Missing #root mount node');
}

createRoot(rootElement).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
);
