import { useEffect, useRef, type KeyboardEvent, type MouseEvent } from "react";
import { trapFocus } from "./focusManagement";

/** Focus, keyboard and backdrop handling shared by every modal overlay. */
export function useOverlayFocus(open: boolean, onClose: () => void, initialFocus?: () => HTMLElement | null) {
  const ref = useRef<HTMLElement>(null);
  const openerRef = useRef<HTMLElement | null>(null);
  const initialFocusRef = useRef(initialFocus);
  initialFocusRef.current = initialFocus;

  // Read during render: by the time effects run, an autoFocus child already has focus.
  if (!open) openerRef.current = null;
  else if (!openerRef.current && typeof document !== "undefined") openerRef.current = document.activeElement as HTMLElement | null;

  useEffect(() => {
    if (!open) return;
    const opener = openerRef.current;
    const frame = requestAnimationFrame(() => {
      const fallback = ref.current?.contains(document.activeElement) ? null : ref.current;
      (initialFocusRef.current?.() ?? fallback)?.focus();
    });
    return () => {
      cancelAnimationFrame(frame);
      opener?.focus?.();
    };
  }, [open]);

  return {
    ref,
    onKeyDown: (event: KeyboardEvent<HTMLElement>) => {
      if (event.key !== "Escape" && event.key !== "Tab") return;
      // An outer overlay must not handle the same key again.
      event.stopPropagation();
      if (event.key === "Tab") return trapFocus(event, ref.current);
      if (event.defaultPrevented) return;
      event.preventDefault();
      onClose();
    },
    onBackdropMouseDown: (event: MouseEvent<HTMLElement>) => {
      if (event.target !== event.currentTarget) return;
      // Stops the browser's default focus change from undoing the focus restore.
      event.preventDefault();
      onClose();
    },
  };
}
