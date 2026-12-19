import {
  Activity,
  AlertTriangle,
  Command,
  KeyRound,
  LayoutDashboard,
  Menu,
  Monitor,
  Moon,
  RefreshCw,
  Server,
  Settings2,
  ShieldCheck,
  Sun,
  X,
} from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { useKeyboardNav } from '../hooks/useKeyboardNav';
import { useLiveTelemetry } from '../hooks/useLiveTelemetry';
import { useTheme } from '../hooks/useTheme';
import { reloadDaemon } from '../lib/api';
import { useRouter, type RoutePath } from '../lib/router';
import { CommandPalette } from './CommandPalette';

const NAV_ITEMS: Array<{ path: RoutePath; label: string; icon: typeof LayoutDashboard }> = [
  { path: '/', label: 'Overview', icon: LayoutDashboard },
  { path: '/approvals', label: 'Approvals', icon: ShieldCheck },
  { path: '/audit', label: 'Audit', icon: Activity },
  { path: '/upstreams', label: 'Upstreams', icon: Server },
  { path: '/access', label: 'Access', icon: KeyRound },
  { path: '/system', label: 'System', icon: Settings2 },
];

export function AppShell({ children }: { children: ReactNode }) {
  const { pathname, navigate } = useRouter();
  const { mode, setMode } = useTheme();
  const { approvals, daemonOnline, refreshNow } = useLiveTelemetry();

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState<string | null>(null);

  const handleReload = async () => {
    setReloading(true);
    setReloadError(null);
    try {
      await reloadDaemon();
      await refreshNow();
    } catch (err) {
      setReloadError(err instanceof Error ? err.message : 'Reload failed');
    } finally {
      setReloading(false);
    }
  };

  useKeyboardNav({
    onPaletteToggle: () => setPaletteOpen((o) => !o),
    onEscape: () => {
      if (paletteOpen) setPaletteOpen(false);
      if (mobileOpen) setMobileOpen(false);
    },
  });

  const pendingCount = approvals.length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="topbar-left">
            <a
              href="/"
              className="wordmark"
              onClick={(e) => {
                e.preventDefault();
                navigate('/');
                setMobileOpen(false);
              }}
            >
              <ShieldCheck size={20} aria-hidden="true" />
              <span>Outpost</span>
            </a>

            <nav className="nav-links" aria-label="Primary navigation">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = pathname === item.path;
                return (
                  <a
                    key={item.path}
                    href={item.path}
                    className="nav-link"
                    aria-current={active ? 'page' : undefined}
                    onClick={(e) => {
                      e.preventDefault();
                      navigate(item.path);
                    }}
                  >
                    <Icon size={15} aria-hidden="true" />
                    <span>{item.label}</span>
                    {item.path === '/approvals' && pendingCount > 0 && (
                      <span className="nav-count" aria-label={`${pendingCount} pending approvals`}>
                        {pendingCount}
                      </span>
                    )}
                  </a>
                );
              })}
            </nav>
          </div>

          <div className="topbar-actions">
            <span
              role="status"
              className={daemonOnline ? 'status-chip status-chip--ok' : 'status-chip'}
              title={daemonOnline ? 'Connected to admin.sock' : 'Daemon offline, declarative mode'}
            >
              <span
                className={
                  daemonOnline
                    ? 'status-indicator status-indicator--live'
                    : 'status-indicator status-indicator--offline'
                }
                aria-hidden="true"
              />
              <span>{daemonOnline ? 'Live' : 'Offline'}</span>
            </span>

            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette"
            >
              <Command size={14} aria-hidden="true" />
              <span className="topbar-action-text">Jump</span>
              <kbd className="kbd-hint">Ctrl+K</kbd>
            </button>

            <button
              type="button"
              className="btn btn-sm"
              onClick={handleReload}
              disabled={!daemonOnline || reloading}
              title={daemonOnline ? 'Hot-reload daemon config' : 'Start daemon to reload'}
            >
              <RefreshCw size={14} aria-hidden="true" />
              <span className="topbar-action-text">{reloading ? 'Reloading…' : 'Reload'}</span>
            </button>

            <div className="theme-switch" role="group" aria-label="Color theme">
              <button
                type="button"
                className="theme-opt"
                aria-pressed={mode === 'light'}
                aria-label="Light theme"
                title="Light mode"
                onClick={() => setMode('light')}
              >
                <Sun size={14} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="theme-opt"
                aria-pressed={mode === 'dark'}
                aria-label="Dark theme"
                title="Dark mode"
                onClick={() => setMode('dark')}
              >
                <Moon size={14} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="theme-opt"
                aria-pressed={mode === 'system'}
                aria-label="System theme"
                title="System theme"
                onClick={() => setMode('system')}
              >
                <Monitor size={14} aria-hidden="true" />
              </button>
            </div>

            <button
              type="button"
              className="btn btn-icon mobile-menu-btn"
              aria-expanded={mobileOpen}
              aria-label="Toggle navigation menu"
              onClick={() => setMobileOpen((v) => !v)}
            >
              {mobileOpen ? <X size={16} aria-hidden="true" /> : <Menu size={16} aria-hidden="true" />}
            </button>
          </div>
        </div>
      </header>

      <nav
        className={mobileOpen ? 'mobile-nav-panel is-open' : 'mobile-nav-panel'}
        aria-label="Mobile navigation"
      >
        <div className="mobile-nav-list">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.path;
            return (
              <a
                key={item.path}
                href={item.path}
                className="nav-link"
                aria-current={active ? 'page' : undefined}
                onClick={(e) => {
                  e.preventDefault();
                  navigate(item.path);
                  setMobileOpen(false);
                }}
              >
                <Icon size={15} aria-hidden="true" />
                <span>{item.label}</span>
                {item.path === '/approvals' && pendingCount > 0 && (
                  <span className="nav-count">{pendingCount}</span>
                )}
              </a>
            );
          })}
        </div>
      </nav>

      {pendingCount > 0 && pathname !== '/approvals' && (
        <div className="approvals-banner" role="region" aria-label="Pending approvals alert">
          <div className="approvals-banner-inner">
            <div className="approvals-banner-msg">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>
                {pendingCount} tool {pendingCount === 1 ? 'call is' : 'calls are'} suspended awaiting
                human approval.
              </span>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => navigate('/approvals')}
            >
              Review approvals
            </button>
          </div>
        </div>
      )}

      <main className="workspace-main">
        {reloadError && (
          <div className="callout callout--danger" role="alert">
            <span>Reload error: {reloadError}</span>
            <button
              type="button"
              className="btn btn-quiet btn-sm"
              onClick={() => setReloadError(null)}
            >
              Dismiss
            </button>
          </div>
        )}
        {children}
      </main>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onReloadDaemon={handleReload}
      />
    </div>
  );
}
