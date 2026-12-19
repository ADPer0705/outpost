interface MutationChipsProps {
  mutations?: string[];
}

function formatMutation(raw: string): { label: string; tone: string } {
  const low = raw.toLowerCase();
  if (low.includes('dlp')) return { label: 'DLP redacted', tone: 'mutate' };
  if (low.includes('unicode') || low.includes('sanitiz')) return { label: 'Unicode sanitized', tone: 'mutate' };
  if (low.includes('truncat')) return { label: 'Truncated', tone: 'warn' };
  return { label: raw, tone: 'mutate' };
}

export function MutationChips({ mutations }: MutationChipsProps) {
  if (!mutations || mutations.length === 0) return null;
  return (
    <span className="row-inline">
      {mutations.map((m, idx) => {
        const info = formatMutation(m);
        return (
          <span key={`${m}-${idx}`} className={`status-chip status-chip--${info.tone}`}>
            {info.label}
          </span>
        );
      })}
    </span>
  );
}
