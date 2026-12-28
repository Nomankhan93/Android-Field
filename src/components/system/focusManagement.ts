const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not(:disabled)',
  'input:not(:disabled):not([type="hidden"])',
  'select:not(:disabled)',
  'textarea:not(:disabled)',
  'details > summary:first-of-type',
  '[contenteditable]:not([contenteditable="false"])',
  '[tabindex]:not([tabindex="-1"])',
].join(',');

function visible(element: HTMLElement) {
  return element.getClientRects().length > 0 && getComputedStyle(element).visibility !== 'hidden';
}

export function focusableWithin(container: HTMLElement | null) {
  if (!container) return [] as HTMLElement[];
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR))
    // [tabindex] can match disabled controls, and inert content cannot take focus.
    .filter(element => !element.matches(':disabled') && !element.closest('[inert]') && visible(element));
}

export function trapFocus(
  event: { key: string; shiftKey: boolean; preventDefault(): void },
  container: HTMLElement | null,
) {
  if (event.key !== 'Tab' || !container) return;
  // Tab skips anything with a negative tabindex, including buttons and links.
  const items = focusableWithin(container).filter(item => !item.matches('[tabindex^="-"]'));
  const first = items[0];
  const last = items.at(-1);
  if (!first || !last) {
    event.preventDefault();
    container.focus();
    return;
  }
  // Leave the move to the browser only if a tab stop remains inside, in the direction of travel.
  // This also covers focus on the container, on a heading with tabindex="-1", or outside.
  const active = document.activeElement;
  const direction = event.shiftKey ? Node.DOCUMENT_POSITION_PRECEDING : Node.DOCUMENT_POSITION_FOLLOWING;
  const staysInside = active !== null && active !== container && container.contains(active)
    && items.some(item => active.compareDocumentPosition(item) & direction);
  if (staysInside) return;
  event.preventDefault();
  (event.shiftKey ? last : first).focus();
}
