// Device-owner marker for the offline field workspace. Kept in its own
// dependency-free module so the landing/auth entry can read, remember, and
// lock the field owner without downloading the encrypted offline store
// (and its attachment/EXIF/TUS/quarantine chain) before sign-in.
export function offlineOwner(): string | null {
  return window.localStorage?.getItem('poem-field-locked')==='yes' ? null : window.localStorage?.getItem('poem-field-owner') || null;
}
export function rememberFieldOwner(ownerId:string) {
  window.localStorage.setItem('poem-field-owner',ownerId);
  window.localStorage.removeItem('poem-field-locked');
  window.dispatchEvent(new Event('poem:field-unlocked'));
}
export function lockFieldDevice() {
  window.localStorage.setItem('poem-field-locked','yes');
  window.localStorage.removeItem('poem-field-owner');
  window.dispatchEvent(new Event('poem:field-locked'));
}
