import { Check, Copy, Maximize2, Minimize2, ShieldAlert } from 'lucide-react';
import { useMemo, useState } from 'react';

interface SafePayloadBoxProps {
  title: string;
  content?: string | null;
  emptyText?: string;
  defaultExpanded?: boolean;
  maxPreviewChars?: number;
}

export function SafePayloadBox({
  title,
  content,
  emptyText = 'No payload recorded.',
  defaultExpanded = false,
  maxPreviewChars = 360,
}: SafePayloadBoxProps) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [pretty, setPretty] = useState(true);
  const [copied, setCopied] = useState(false);

  const raw = content ?? '';

  const { formatted, isJSON } = useMemo(() => {
    const trimmed = raw.trim();
    if (!trimmed) return { formatted: '', isJSON: false };
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        return { formatted: JSON.stringify(parsed, null, 2), isJSON: true };
      } catch {
        return { formatted: raw, isJSON: false };
      }
    }
    return { formatted: raw, isJSON: false };
  }, [raw]);

  const activeText = pretty && isJSON ? formatted : raw;
  const isTruncated = !expanded && activeText.length > maxPreviewChars;
  const displayText = isTruncated ? `${activeText.slice(0, maxPreviewChars)}…` : activeText;

  const handleCopy = async () => {
    if (!activeText) return;
    try {
      await navigator.clipboard.writeText(activeText);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable.
    }
  };

  return (
    <div className="untrusted-box">
      <div className="untrusted-box-header">
        <span className="untrusted-box-title">
          <ShieldAlert size={14} aria-hidden="true" />
          <span>{title} (untrusted input)</span>
        </span>
        <div className="untrusted-box-actions">
          {isJSON && (
            <button
              type="button"
              className="btn btn-quiet btn-sm"
              onClick={() => setPretty((p) => !p)}
            >
              {pretty ? 'Raw' : 'Pretty JSON'}
            </button>
          )}
          {activeText.length > maxPreviewChars && (
            <button
              type="button"
              className="btn btn-quiet btn-sm"
              onClick={() => setExpanded((e) => !e)}
            >
              {expanded ? (
                <>
                  <Minimize2 size={13} aria-hidden="true" />
                  <span>Collapse</span>
                </>
              ) : (
                <>
                  <Maximize2 size={13} aria-hidden="true" />
                  <span>Expand</span>
                </>
              )}
            </button>
          )}
          {activeText && (
            <button type="button" className="btn btn-quiet btn-sm" onClick={handleCopy}>
              {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
          )}
        </div>
      </div>
      <pre className="payload-pre">{displayText || emptyText}</pre>
    </div>
  );
}
