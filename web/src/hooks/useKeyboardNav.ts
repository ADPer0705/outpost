import { useEffect } from 'react';

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName.toLowerCase();
  return tag === 'input' || tag === 'textarea' || tag === 'select' || target.isContentEditable;
}

export function useKeyboardNav(handlers: {
  onPaletteToggle?: () => void;
  onSearchFocus?: () => void;
  onNext?: () => void;
  onPrev?: () => void;
  onApprove?: () => void;
  onDeny?: () => void;
  onEscape?: () => void;
}) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        handlers.onPaletteToggle?.();
        return;
      }

      if (e.key === 'Escape') {
        handlers.onEscape?.();
        return;
      }

      if (isTypingTarget(e.target)) {
        return;
      }

      if (e.key === '/') {
        if (handlers.onSearchFocus) {
          e.preventDefault();
          handlers.onSearchFocus();
        }
        return;
      }

      if (e.key === 'j') {
        if (handlers.onNext) {
          e.preventDefault();
          handlers.onNext();
        }
        return;
      }

      if (e.key === 'k') {
        if (handlers.onPrev) {
          e.preventDefault();
          handlers.onPrev();
        }
        return;
      }

      if (e.key === 'a') {
        if (handlers.onApprove) {
          e.preventDefault();
          handlers.onApprove();
        }
        return;
      }

      if (e.key === 'd') {
        if (handlers.onDeny) {
          e.preventDefault();
          handlers.onDeny();
        }
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handlers]);
}
