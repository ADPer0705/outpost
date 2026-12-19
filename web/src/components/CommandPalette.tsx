import { Search, X } from 'lucide-react';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { useLiveTelemetry } from '../hooks/useLiveTelemetry';
import { useRouter } from '../lib/router';

export interface PaletteItem {
  id: string;
  label: string;
  section: string;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onReloadDaemon: () => void;
}

export function CommandPalette({ open, onClose, onReloadDaemon }: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const titleId = useId();
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const { navigate } = useRouter();
  const { overview } = useLiveTelemetry();

  const items = useMemo<PaletteItem[]>(() => {
    const base: PaletteItem[] = [
      { id: 'nav-overview', label: 'Overview', section: 'Workspaces', onSelect: () => navigate('/') },
      { id: 'nav-approvals', label: 'Approvals Inbox', section: 'Workspaces', onSelect: () => navigate('/approvals') },
      { id: 'nav-totp', label: 'TOTP Setup', section: 'Workspaces', onSelect: () => navigate('/approvals?tab=totp') },
      { id: 'nav-audit', label: 'Audit Live Stream', section: 'Workspaces', onSelect: () => navigate('/audit') },
      { id: 'nav-verify', label: 'Verify Audit Chain', section: 'Workspaces', onSelect: () => navigate('/audit?tab=verify') },
      { id: 'nav-upstreams', label: 'Upstream Servers', section: 'Workspaces', onSelect: () => navigate('/upstreams') },
      { id: 'nav-tofu', label: 'TOFU & Compiled Tools', section: 'Workspaces', onSelect: () => navigate('/upstreams?tab=tofu') },
      { id: 'nav-policies', label: 'Access Policies & Simulator', section: 'Workspaces', onSelect: () => navigate('/access?tab=policies') },
      { id: 'nav-clients', label: 'MCP Clients', section: 'Workspaces', onSelect: () => navigate('/access?tab=clients') },
      { id: 'nav-vault', label: 'Secrets Vault', section: 'Workspaces', onSelect: () => navigate('/access?tab=vault') },
      { id: 'nav-doctor', label: 'Security Doctor & Waivers', section: 'Workspaces', onSelect: () => navigate('/system?tab=doctor') },
      { id: 'nav-settings', label: 'Settings & Model Manager', section: 'Workspaces', onSelect: () => navigate('/system?tab=settings') },
      { id: 'nav-yaml', label: 'Raw YAML Editor', section: 'Workspaces', onSelect: () => navigate('/system?tab=yaml') },
      { id: 'act-reload', label: 'Reload live daemon config', section: 'Actions', onSelect: onReloadDaemon },
      { id: 'act-add-upstream', label: 'Add upstream server', section: 'Actions', onSelect: () => navigate('/upstreams?new=1') },
    ];

    if (overview?.upstreams) {
      for (const u of overview.upstreams) {
        base.push({
          id: `up-${u.name}`,
          label: `Upstream: ${u.name}`,
          section: 'Upstreams',
          onSelect: () => navigate(`/upstreams?upstream=${encodeURIComponent(u.name)}`),
        });
      }
    }

    return base;
  }, [navigate, onReloadDaemon, overview]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (it) => it.label.toLowerCase().includes(q) || it.section.toLowerCase().includes(q),
    );
  }, [items, query]);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open) {
      setQuery('');
      setActiveIdx(0);
      if (!dlg.open) {
        dlg.showModal();
      }
      window.setTimeout(() => inputRef.current?.focus(), 10);
    } else if (dlg.open) {
      dlg.close();
    }
  }, [open]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  const runItem = (item: PaletteItem | undefined) => {
    if (!item) return;
    onClose();
    item.onSelect();
  };

  return (
    <dialog
      ref={dialogRef}
      className="native-dialog"
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
    >
      <div className="dialog-inner">
        <div className="dialog-header">
          <div className="row-inline">
            <Search size={16} aria-hidden="true" />
            <h2 id={titleId} className="sr-only">
              Command palette
            </h2>
            <input
              ref={inputRef}
              type="text"
              className="input-control"
              placeholder="Jump to workspace, upstream, or action…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'ArrowDown') {
                  e.preventDefault();
                  setActiveIdx((i) => Math.min(i + 1, Math.max(0, filtered.length - 1)));
                } else if (e.key === 'ArrowUp') {
                  e.preventDefault();
                  setActiveIdx((i) => Math.max(i - 1, 0));
                } else if (e.key === 'Enter') {
                  e.preventDefault();
                  runItem(filtered[activeIdx]);
                }
              }}
            />
          </div>
          <button
            type="button"
            className="btn btn-quiet btn-icon"
            onClick={onClose}
            aria-label="Close command palette"
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <div className="palette-list" role="listbox" aria-label="Commands">
          {filtered.length === 0 ? (
            <div className="empty-state">
              <span className="empty-state-desc">No matching routes or actions.</span>
            </div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={idx === activeIdx}
                className={idx === activeIdx ? 'palette-item is-active' : 'palette-item'}
                onClick={() => runItem(item)}
              >
                <span>{item.label}</span>
                <span className="muted-text">{item.section}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </dialog>
  );
}
