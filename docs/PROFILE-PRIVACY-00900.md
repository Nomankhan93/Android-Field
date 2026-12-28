# Profile privacy package — migration 00900

Migration: `20261013000900_profile_privacy_projection.sql`
(head 00900, 119 migrations). Source: volunteers audit
2026-12-28 (V-1 / B-03), owner-approved 2026-12-28. Repo-only until
the owner applies it hosted (`supabase db push`); the frontend
degrades gracefully before that (see below). Real GPS/ID/money OFF,
2.46 not started, 2.45 exit gate unchanged.

## What changes

- **Minimal search card.** `search_volunteers` returns only
  `user_id`, `geography_id` (area), `status`,
  `independently_verified` (badge), shortlist fields, and a
  `details` projection of `full_name`, `skills`, `languages`,
  `availability`. Phone, home address (`details.address` and the
  legacy `details.area`, which stores the full address), union
  council, and reference contacts are never in the search payload.
  Caller gates, filters, eligibility, and pagination are unchanged;
  the function is now SECURITY DEFINER because authenticated no
  longer holds SELECT on the `details` column its filters read.
- **Detail on demand with tier redaction.** New
  `get_volunteer_profile(p_user, p_org)`:
  - `self` — the owner, full profile.
  - `staff` — `can_manage_volunteers` (profile/document review
    need), full profile.
  - `full` — NGO admin where the subject has an accepted (active)
    work assignment, an active survey assignment, or active
    membership of that organization: contact fields included.
  - `recruitment` — NGO admin whose only relationship is weak
    (offered assignment, pending/accepted invitation on an open
    opportunity, or a legacy profile share): professional fields
    only; phone, address, union council, references, and photo are
    withheld, and the response says so (`redacted`,
    `withheld_fields`).
  - Anyone else (peer, unrelated organization, anon) is refused.
  Offered/pending relationships never unlock the full profile.
  Every non-self read writes an `audit_events` row
  (`profile_read`, with tier and whether contact fields were
  included); the subject can see reads of their own profile.
- **Allowlisted projections.** Detail keys are projected through an
  allowlist at every tier, so an unknown/future sensitive key is
  never returned. `ProfileDetailsView` likewise renders only known
  keys, in a fixed order — no generic key rendering.
- **Direct table SELECT revoked on detail columns.**
  `revoke all on public.volunteer_profiles from anon,authenticated`
  plus a column-scoped grant of
  `(user_id, status, geography_id, version, updated_at)` (same
  pattern as survey response redaction 00840). The `profiles_read`
  RLS policy still applies to those columns. Own-profile and
  selected-profile reads in the UI go through the RPC.
- **Photo follows tiers.** `profile_photo_access` read now requires
  self, staff, or a full-tier relationship; recruitment-tier
  (offered/pending/share-only) access no longer unlocks photo
  bytes.

## Graceful degradation before `db push`

The deployed frontend works against the pre-00900 hosted database:
search rows are re-normalized client-side to the card shape (legacy
full-row payloads are dropped to card fields immediately and never
rendered), opening a profile shows the card with a "pending
database update" notice instead of a legacy full-row read, and the
own-profile read falls back to the legacy own-row select only while
the RPC is missing. Once 00900 is applied, the RPC paths take over
and the fallback stops working by design.

## Residual limits

- Until the owner pushes 00900, the hosted `search_volunteers`
  still returns full rows over the wire to authorized searchers
  (the UI discards the extra fields, but the server fix is the
  migration). Push promptly.
- `can_read_profile` is unchanged: it still gates the safe-column
  table read, verified-experience reads, and work-experience
  history at the old relationship scope. Detail columns are
  protected by the column grant + RPC tiers, not by that policy.
- Retired permanent profile sharing (`set_profile_sharing`, audit
  V-2) is not in this package; a legacy share now grants only the
  recruitment tier, never contact fields.
- Recruitment snapshots taken at application time (which include
  phone) and independent-verification subject snapshots are
  unchanged; retention/erasure classes for profile data remain
  open (audit V-6).
- Hosted behaviour is unverified until the owner pushes and the
  synthetic smoke runs; no hosted DB/Auth mutation was made by
  Muse for this package.

## Validation

`scripts/test-profile-privacy-00900.mjs` (11 scenarios, in
`npm test` chain as `test:profile-privacy-00900`): searcher card
has no phone/address/references; pending invitation and offered
assignment stay recruitment-redacted (incl. photo bytes); accepted
assignment, active membership, staff, and self get contact fields;
peer/unrelated/anon refused; audit rows on full/recruitment/staff
reads and none on self; direct SELECT on detail columns denied
while safe columns work under RLS; unknown detail key never
returned or rendered.
