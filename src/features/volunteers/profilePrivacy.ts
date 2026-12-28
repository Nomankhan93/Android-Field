// Profile privacy tiers (migration 00900). Directory search returns a
// minimal card; the full profile comes from get_volunteer_profile with
// server-side redaction by relationship stage. The client re-applies
// the same allowlists so a pre-00900 server payload (full rows) is
// dropped to the card shape immediately and never rendered or stored.

export type DirectoryCard = {
  user_id: string;
  geography_id: string | null;
  status: string;
  independently_verified: boolean;
  details: {
    full_name?: string;
    skills?: string;
    languages?: string;
    availability?: string;
  };
  shortlist_status: string | null;
  shortlist_note: string | null;
  shortlist_version: number | null;
};

export type VolunteerProfileDetail = {
  user_id: string;
  geography_id: string | null;
  status: string;
  version: number;
  updated_at: string;
  independently_verified: boolean;
  access_tier: "self" | "staff" | "full" | "recruitment";
  redacted: boolean;
  withheld_fields: string[];
  details: Record<string, unknown>;
  photo_path: string | null;
  photo_updated_at: string | null;
  review_note: string | null;
  review_checks: Record<string, unknown> | null;
};

const CARD_KEYS = ["full_name", "skills", "languages", "availability"] as const;

function pickString(details: Record<string, unknown>, key: string) {
  const value = details[key];
  return typeof value === "string" && value ? value : undefined;
}

/** Reduce any search row (new card or legacy full row) to the card. */
export function normalizeDirectoryCard(row: Record<string, unknown>): DirectoryCard {
  const raw = (row.details && typeof row.details === "object"
    ? row.details
    : {}) as Record<string, unknown>;
  const details: DirectoryCard["details"] = {};
  for (const key of CARD_KEYS) {
    const value = pickString(raw, key);
    if (value !== undefined) details[key] = value;
  }
  return {
    user_id: String(row.user_id || ""),
    geography_id: typeof row.geography_id === "string" ? row.geography_id : null,
    status: String(row.status || ""),
    independently_verified: row.independently_verified === true,
    details,
    shortlist_status: typeof row.shortlist_status === "string" ? row.shortlist_status : null,
    shortlist_note: typeof row.shortlist_note === "string" ? row.shortlist_note : null,
    shortlist_version: typeof row.shortlist_version === "number" ? row.shortlist_version : null,
  };
}

/** True when an RPC error means the function is not deployed yet
 * (pre-00900 hosted database), so the UI can degrade honestly. */
export function isMissingRpcError(error: unknown): boolean {
  const e = error as { code?: string; message?: string } | null;
  if (!e) return false;
  return e.code === "PGRST202" || e.code === "42883"
    || /could not find the function|function .* does not exist/i.test(e.message || "");
}
