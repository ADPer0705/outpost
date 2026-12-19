import { AlertCircle, Inbox, RefreshCw } from 'lucide-react';
import type { ReactNode } from 'react';

interface DataStateProps {
  loading?: boolean;
  error?: string | null;
  empty?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyAction?: ReactNode;
  onRetry?: () => void;
  children: ReactNode;
}

export function DataState({
  loading = false,
  error = null,
  empty = false,
  emptyTitle = 'Nothing recorded yet',
  emptyDescription = 'No items match the current state.',
  emptyAction,
  onRetry,
  children,
}: DataStateProps) {
  if (loading) {
    return (
      <div className="skeleton-stack" aria-busy="true" aria-label="Loading">
        <div className="skeleton-line skeleton-line--short" />
        <div className="skeleton-line" />
        <div className="skeleton-line skeleton-line--mid" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="error-state" role="alert">
        <div className="row-inline">
          <AlertCircle size={18} aria-hidden="true" />
          <span className="error-state-title">Unable to load view</span>
        </div>
        <p className="error-state-desc">{error}</p>
        {onRetry && (
          <button type="button" className="btn btn-sm" onClick={onRetry}>
            <RefreshCw size={14} aria-hidden="true" />
            <span>Retry</span>
          </button>
        )}
      </div>
    );
  }

  if (empty) {
    return (
      <div className="empty-state">
        <div className="row-inline">
          <Inbox size={18} aria-hidden="true" />
          <span className="empty-state-title">{emptyTitle}</span>
        </div>
        <p className="empty-state-desc">{emptyDescription}</p>
        {emptyAction}
      </div>
    );
  }

  return <>{children}</>;
}
