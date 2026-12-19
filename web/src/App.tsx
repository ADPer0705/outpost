import { Lock, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { AppShell } from './components/AppShell';
import { TelemetryProvider } from './hooks/useLiveTelemetry';
import { bootstrapSession, setAuthLostHandler } from './lib/api';
import { RouterProvider, useRouter } from './lib/router';
import { AccessPage } from './pages/AccessPage';
import { ApprovalsPage } from './pages/ApprovalsPage';
import { AuditPage } from './pages/AuditPage';
import { OverviewPage } from './pages/OverviewPage';
import { SystemPage } from './pages/SystemPage';
import { UpstreamsPage } from './pages/UpstreamsPage';

function WorkspaceRouter() {
  const { pathname } = useRouter();

  switch (pathname) {
    case '/':
      return <OverviewPage />;
    case '/approvals':
      return <ApprovalsPage />;
    case '/audit':
      return <AuditPage />;
    case '/upstreams':
      return <UpstreamsPage />;
    case '/access':
      return <AccessPage />;
    case '/system':
      return <SystemPage />;
    default:
      return <OverviewPage />;
  }
}

export function App() {
  const [authState, setAuthState] = useState<'loading' | 'authenticated' | 'unauthenticated'>(
    'loading',
  );
  const [authError, setAuthError] = useState<string | null>(null);

  useEffect(() => {
    setAuthLostHandler(() => {
      setAuthState('unauthenticated');
      setAuthError('Your UI session expired or was revoked.');
    });
    return () => setAuthLostHandler(null);
  }, []);

  useEffect(() => {
    let cancelled = false;
    void bootstrapSession().then((res) => {
      if (cancelled) return;
      if (res.authenticated) {
        setAuthState('authenticated');
        setAuthError(null);
      } else {
        setAuthState('unauthenticated');
        if (res.error) setAuthError(res.error);
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  if (authState === 'loading') {
    return (
      <main className="workspace-main">
        <div className="panel">
          <div className="skeleton-stack" aria-busy="true" aria-label="Authenticating session">
            <div className="skeleton-line skeleton-line--short" />
            <div className="skeleton-line" />
          </div>
        </div>
      </main>
    );
  }

  if (authState === 'unauthenticated') {
    return (
      <main className="workspace-main">
        <section className="panel" aria-labelledby="auth-required-heading">
          <div className="panel-header">
            <div className="row-inline">
              <ShieldCheck size={18} aria-hidden="true" />
              <h1 id="auth-required-heading">Outpost UI authentication required</h1>
            </div>
            <span className="status-chip status-chip--warn">Locked</span>
          </div>
          <div className="panel-body">
            <p className="page-subtitle">
              The embedded Web UI requires a single-use cryptographic bootstrap URL minted on
              startup. Launch <code className="mono-val">outpost ui</code> (or open the bootstrap
              URL printed by <code className="mono-val">outpost serve --ui</code>) to authenticate
              this browser session.
            </p>
            {authError && (
              <div className="callout callout--warn" role="alert">
                <div className="callout-body">
                  <Lock size={16} aria-hidden="true" />
                  <span>{authError}</span>
                </div>
              </div>
            )}
          </div>
        </section>
      </main>
    );
  }

  return (
    <RouterProvider>
      <TelemetryProvider authenticated>
        <AppShell>
          <WorkspaceRouter />
        </AppShell>
      </TelemetryProvider>
    </RouterProvider>
  );
}
