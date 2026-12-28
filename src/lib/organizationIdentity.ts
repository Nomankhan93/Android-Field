import { rpc } from "./supabase/client";
import {friendlyError} from "./observability.ts";

// Organization identity + operating-areas enforcement (migration 00860).
// The frontend deploys ahead of the hosted database: until the owner applies
// migration 20261013000860, the new RPCs/table are absent. Pre-checks then
// degrade gracefully (return null / a clear not-active notice) and existing
// flows keep their pre-00860 behavior; server errors still surface unchanged.

export const identityEnforcementMigration = "20261013000860";

export function normalizeOrgName(value: string) {
  return value.trim().toLowerCase().replace(/\s+/g, " ");
}
export function normalizeRegistrationNumber(value: string) {
  return value.toUpperCase().replace(/[^A-Z0-9]/g, "");
}
export function organizationIdentityChanged(
  current: { name: string; registration_number: string },
  next: { name: string; registration_number: string },
) {
  return (
    normalizeOrgName(next.name) !== normalizeOrgName(current.name) ||
    normalizeRegistrationNumber(next.registration_number) !==
      normalizeRegistrationNumber(current.registration_number)
  );
}

export type IdentityConflicts = {
  name_conflict: boolean;
  registration_conflict: boolean;
  submitted_application_conflict: boolean;
};

function isMissingRpc(error: unknown) {
  const message = String((error as Error)?.message || error || "");
  return /could not find the function|schema cache|PGRST202|does not exist/i.test(message);
}

// Returns null when the pre-check is unavailable (pre-migration hosted DB or
// transient failure); callers proceed and let the server decide.
export async function organizationIdentityConflicts(
  name: string,
  registration: string,
  excludeOrg: string | null,
): Promise<IdentityConflicts | null> {
  try {
    return (await rpc("organization_identity_conflicts", {
      p_name: name,
      p_registration: registration,
      p_exclude_org: excludeOrg,
    })) as unknown as IdentityConflicts;
  } catch {
    return null;
  }
}

export function identityConflictMessage(conflicts: IdentityConflicts | null): string {
  if (!conflicts) return "";
  if (conflicts.name_conflict)
    return "An active or pending organization with this name already exists. Duplicate organization names are not allowed — if this is the same organization, coordinate with its admins instead of creating a duplicate.";
  if (conflicts.registration_conflict)
    return "An active or pending organization with this registration number already exists. Duplicate registration numbers are not allowed.";
  if (conflicts.submitted_application_conflict)
    return "Another submitted Partner NGO application already uses this organization name or registration number. Coordinate with its applicant instead of submitting a duplicate.";
  return "";
}

// Translate a missing-RPC failure from the new identity-change flow into a
// clear activation notice; any other error passes through unchanged.
export function identityChangeError(error: unknown): string {
  if (isMissingRpc(error))
    return `Organization identity re-verification is not active on the server yet. Your name/registration change was not saved — it will work after the pending database update (migration ${identityEnforcementMigration}) is applied. Contact details can still be saved with the current name and registration number.`;
  return friendlyError(error, "Identity change request failed.");
}
