interface StatusBadgeProps {
  value: string;
}

const TONE_MAP: Record<string, { label: string; tone: string }> = {
  HEALTHY: { label: 'Healthy', tone: 'ok' },
  ALLOW: { label: 'Allow', tone: 'ok' },
  allow: { label: 'Allow', tone: 'ok' },
  CLEAN: { label: 'Clean', tone: 'ok' },
  trusted: { label: 'Trusted', tone: 'ok' },
  ACCEPTED: { label: 'Accepted', tone: 'ok' },
  valid: { label: 'Valid', tone: 'ok' },

  CONNECTING: { label: 'Connecting', tone: 'accent' },
  on_demand: { label: 'On demand', tone: 'accent' },
  eager: { label: 'Eager', tone: 'accent' },

  DEGRADED: { label: 'Degraded', tone: 'warn' },
  SUSPEND: { label: 'Suspend', tone: 'warn' },
  ask: { label: 'Ask', tone: 'warn' },
  ELEVATED: { label: 'Elevated', tone: 'warn' },
  HIGH: { label: 'High', tone: 'warn' },
  WARN: { label: 'Warn', tone: 'warn' },

  FAILED: { label: 'Failed', tone: 'danger' },
  DENY: { label: 'Deny', tone: 'danger' },
  deny: { label: 'Deny', tone: 'danger' },
  ERROR: { label: 'Error', tone: 'danger' },
  QUARANTINE: { label: 'Quarantine', tone: 'danger' },
  quarantined: { label: 'Quarantined', tone: 'danger' },
  CRITICAL: { label: 'Critical', tone: 'danger' },

  STOPPED: { label: 'Stopped', tone: 'neutral' },
  offline: { label: 'Offline', tone: 'neutral' },
  MUTATE: { label: 'Mutated', tone: 'mutate' },
};

export function StatusBadge({ value }: StatusBadgeProps) {
  const entry = TONE_MAP[value] || { label: value || 'Unknown', tone: 'neutral' };
  const cls = entry.tone === 'neutral' ? 'status-chip' : `status-chip status-chip--${entry.tone}`;
  return <span className={cls}>{entry.label}</span>;
}
