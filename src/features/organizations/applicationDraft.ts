// Pure helpers for the organization application wizard: unsaved-changes
// detection and the save-before-submit orchestration. Kept free of React and
// Supabase so the behaviour is unit-testable.

export type ApplicationDraftSnapshot = {
  draft: Record<string, string>;
  areas: string[];
  programs: string[];
};

function sameSet(a: string[], b: string[]) {
  if (a.length !== b.length) return false;
  const sortedA = [...a].sort();
  const sortedB = [...b].sort();
  return sortedA.every((value, index) => value === sortedB[index]);
}

export function isApplicationDraftDirty(
  saved: ApplicationDraftSnapshot,
  current: ApplicationDraftSnapshot,
): boolean {
  const keys = new Set([...Object.keys(saved.draft), ...Object.keys(current.draft)]);
  for (const key of keys) {
    if ((saved.draft[key] ?? "") !== (current.draft[key] ?? "")) return true;
  }
  if (!sameSet(saved.areas, current.areas)) return true;
  if (!sameSet(saved.programs, current.programs)) return true;
  return false;
}

// Submit must never send a stale saved draft while Review shows newer edits:
// when dirty, persist first and submit the freshly saved record (with its new
// version). A failed save aborts the submit.
export async function submitWithSaveFirst<T>(options: {
  dirty: boolean;
  save: () => Promise<T>;
  submit: (saved: T | null) => Promise<void>;
}): Promise<"submitted" | "saved-then-submitted"> {
  if (!options.dirty) {
    await options.submit(null);
    return "submitted";
  }
  const saved = await options.save();
  await options.submit(saved);
  return "saved-then-submitted";
}
