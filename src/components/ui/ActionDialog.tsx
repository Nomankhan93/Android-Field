import { useEffect, useId, useRef, useState } from "react";
import { useOverlayFocus } from "../system/useOverlayFocus";

export function ActionDialog({
  open,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  danger = false,
  reasonLabel,
  initialReason = "",
  minReasonLength = 5,
  busy = false,
  onCancel,
  onConfirm,
}: {
  open: boolean;
  title: string;
  description?: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  reasonLabel?: string;
  initialReason?: string;
  minReasonLength?: number;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: (reason: string) => void | Promise<void>;
}) {
  const [reason, setReason] = useState(initialReason);
  const [wasOpen, setWasOpen] = useState(open);
  const [pending, setPending] = useState(false);
  const submissionRef = useRef<object | null>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const reasonRef = useRef<HTMLTextAreaElement>(null);
  const titleId = useId();
  const descriptionId = useId();
  const working = busy || pending;
  const { ref, onKeyDown, onBackdropMouseDown } = useOverlayFocus(
    open,
    () => { if (!working) onCancel(); },
    () => (reasonLabel ? reasonRef.current : cancelRef.current),
  );

  // Each opening starts with a fresh reason. Typing is never wiped while the dialog stays open.
  if (open !== wasOpen) {
    setWasOpen(open);
    if (open) setReason(initialReason);
  }

  useEffect(() => {
    if (!open) return;
    return () => {
      submissionRef.current = null;
      setPending(false);
    };
  }, [open]);

  // Disabling the focused button drops focus to the page, so hold it on the dialog.
  useEffect(() => {
    if (open && working) ref.current?.focus();
  }, [open, working, ref]);

  // The ref blocks a second click even before the disabled state has rendered.
  async function confirm() {
    if (submissionRef.current) return;
    const submission = (submissionRef.current = {});
    setPending(true);
    try {
      await onConfirm(reason.trim());
    } finally {
      if (submissionRef.current === submission) {
        submissionRef.current = null;
        setPending(false);
      }
    }
  }

  if (!open) return null;
  const valid = !reasonLabel || reason.trim().length >= minReasonLength;

  return (
    <div className="action-dialog-backdrop" role="presentation" onMouseDown={onBackdropMouseDown}>
      <section
        ref={ref}
        className="action-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descriptionId : undefined}
        aria-busy={working || undefined}
        tabIndex={-1}
        onKeyDown={onKeyDown}
      >
        <div className="action-dialog-copy">
          <span className="eyebrow">CONFIRM ACTION</span>
          <h2 id={titleId}>{title}</h2>
          {description && <p id={descriptionId}>{description}</p>}
        </div>
        {reasonLabel && (
          <label className="field">
            {reasonLabel}
            <textarea
              ref={reasonRef}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              minLength={minReasonLength}
              maxLength={2000}
              readOnly={working}
              required
            />
          </label>
        )}
        <div className="action-dialog-actions">
          <button ref={cancelRef} type="button" className="secondary" disabled={working} onClick={onCancel}>{cancelLabel}</button>
          <button type="button" className={danger ? "danger-action" : "primary"} disabled={working || !valid} onClick={() => void confirm()}>
            {working ? "Please wait…" : confirmLabel}
          </button>
        </div>
      </section>
    </div>
  );
}
