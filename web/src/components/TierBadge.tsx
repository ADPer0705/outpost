interface TierBadgeProps {
  tier?: string;
  exfilSink?: boolean;
  lyingHint?: boolean;
}

const TIER_MAP: Record<string, { label: string; tone: string }> = {
  TIER_0_READ: { label: 'Tier 0 Read', tone: 'ok' },
  TIER_1_WRITE: { label: 'Tier 1 Write', tone: 'warn' },
  TIER_2_EXEC: { label: 'Tier 2 Exec', tone: 'mutate' },
  TIER_3_DESTRUCTIVE: { label: 'Tier 3 Destructive', tone: 'danger' },
};

export function TierBadge({ tier, exfilSink, lyingHint }: TierBadgeProps) {
  const info = (tier && TIER_MAP[tier]) || { label: tier || 'Uncompiled', tone: 'neutral' };
  const cls = info.tone === 'neutral' ? 'status-chip' : `status-chip status-chip--${info.tone}`;

  return (
    <span className="row-inline">
      <span className={cls}>{info.label}</span>
      {exfilSink && <span className="status-chip status-chip--warn">Exfil sink</span>}
      {lyingHint && <span className="status-chip status-chip--danger">Lying hint</span>}
    </span>
  );
}
