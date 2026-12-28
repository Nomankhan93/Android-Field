// Pure derivation of the field-sync label. "Synced" is claimed only when the
// survey queue, device drafts, attendance copies and attachments are all
// confirmed synced AND the status refresh itself succeeded. Checking, error,
// pending, backoff and on-device states each get an honest label.

export type SyncCounts = {
  /** Queued surveys not yet acknowledged by the server. */
  pending: number;
  /** Queued surveys that need manual attention. */
  attention: number;
  /** All queued surveys (pending + attention). */
  total: number;
  /** Pending surveys currently waiting out a retry backoff. */
  waiting: number;
  /** Earliest next retry time (epoch ms) among backing-off surveys. */
  backoffUntil: number | null;
  /** Unsynced device drafts. */
  drafts: number;
  /** Unsynced attendance copies. */
  attendance: number;
  /** Attachments not yet uploaded. */
  attachments: number;
};

export type SyncLabelState = {
  online: boolean;
  syncing: boolean;
  /** True only after a successful status refresh. */
  loaded: boolean;
  /** Refresh/sync error message, if the last attempt failed. */
  error: string;
  counts: SyncCounts;
  now: number;
};

export type SyncLabel = {
  full: string;
  compact: string;
  badge: string;
  tone: "neutral" | "info" | "success" | "warning" | "danger";
};

const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`;

export function deriveSyncLabel(state: SyncLabelState): SyncLabel {
  const { online, syncing, loaded, error, counts, now } = state;
  const onDevice = counts.drafts + counts.attendance + counts.attachments;
  const unsynced = counts.total + onDevice;

  if (error) {
    return {
      full: "Sync status unavailable — open for details",
      compact: "Sync error",
      badge: "Error",
      tone: "danger",
    };
  }
  if (!loaded) {
    return { full: "Checking sync…", compact: "Checking…", badge: "Checking", tone: "neutral" };
  }
  if (counts.attention > 0) {
    return {
      full: `${plural(counts.attention, "survey")} need attention`,
      compact: `Attention · ${counts.attention}`,
      badge: "Attention",
      tone: "danger",
    };
  }
  if (!online) {
    return {
      full: unsynced ? `Offline · ${unsynced} on device` : "Offline",
      compact: unsynced ? `Offline · ${unsynced}` : "Offline",
      badge: "Offline",
      tone: "warning",
    };
  }
  if (syncing) {
    return { full: "Syncing surveys…", compact: "Syncing…", badge: "Syncing", tone: "info" };
  }
  if (counts.pending > 0) {
    const backingOff = counts.waiting >= counts.pending && counts.backoffUntil !== null && counts.backoffUntil > now;
    if (backingOff) {
      const time = new Date(counts.backoffUntil as number).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      return {
        full: `${plural(counts.pending, "survey")} waiting to retry · next attempt ${time}`,
        compact: `Retry pending · ${counts.pending}`,
        badge: "Retry pending",
        tone: "warning",
      };
    }
    return {
      full: `${counts.pending} waiting to sync`,
      compact: `Pending · ${counts.pending}`,
      badge: "Pending",
      tone: "warning",
    };
  }
  if (onDevice > 0) {
    const parts = [
      counts.drafts ? plural(counts.drafts, "draft") : "",
      counts.attendance ? `${counts.attendance} attendance ${counts.attendance === 1 ? "copy" : "copies"}` : "",
      counts.attachments ? plural(counts.attachments, "attachment") : "",
    ].filter(Boolean);
    return {
      full: `Surveys synced · ${parts.join(", ")} still on device`,
      compact: `On device · ${onDevice}`,
      badge: "On device",
      tone: "warning",
    };
  }
  return { full: "All field work synced", compact: "Synced", badge: "Synced", tone: "success" };
}
