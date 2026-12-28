# Operating areas — whole country / province / division

Owner decisions 2026-12-27: an organization may select **Whole Pakistan**,
a whole province (e.g. Whole Sindh), a whole division (e.g. Whole Mirpur
Khas Division), a district, or a narrower area. No narrower selection is
required at any level.

## Model: explicit kinds end to end

The stored `partner_ngo_applications.operating_area_ids` /
`organization_areas.geography_id` is the country/province/division node
itself (migration `20261013000810_whole_country_province_division_operating_areas.sql`,
head 00810 / 110 migrations). Coverage is ancestry-based:
`operatingAreaCovers` in `src/features/geography/areaSelection.ts` — a
stored area covers itself and every descendant, and the country node
covers the whole hierarchy. So a Whole Sindh organization covers any
Sindh district/taluka target; Whole Pakistan covers everything.

Why not expand to constituent district ids at save time? A consumer audit
(2026-12-27) found **no exact-id matching consumer** of
`organization_areas`: only the two save RPCs
(`save_partner_ngo_application`, `save_ngo_operations`), the approval
copy in `review_partner_ngo_application` (id-agnostic), and display/edit
captions (NgoOperations, OrganizationDashboard count, application
review). Explicit storage therefore breaks nothing, preserves the
whole-area intent in one row, and stays correct when districts are added
later; expansion would store up to 172 district rows for Whole Pakistan,
lose the intent, and go stale.

## Country node

No country level existed (provinces are roots). Migration 00810 seeds
Pakistan (`PKREF-PK`, kind `country`) as a **standalone root**, not as
the parent of provinces — reparenting would change every geography
path/caption and province-root assumption (profile picker, selectors,
`save_geography` province-parent rule). It is a system node:
`save_geography`/`geo_rank` are unchanged, so it cannot be created,
moved or deactivated through geography admin, and it is hidden from
geography master data and non-operating area selectors. It appears only
as the explicit "Whole Pakistan (all provinces)" choice in operating-area
selectors.

## Overlap rules (UI)

- Adding an area already covered by a broader selected area is prevented
  with a visible reason ("Already covered by Whole Sindh …").
- Adding a broader area replaces narrower areas it covers (Whole Sindh +
  Umerkot can never both be stored from the UI; same for district + its
  taluka, and Whole Pakistan replaces everything).
- Exact duplicates are prevented; a pending selection auto-commits on
  Save draft / Save & continue / Save operations.

The RPCs dedupe exact ids and validate kind/active/authorization;
ancestor+descendant pairs sent by a non-UI client would be stored as a
harmless coverage union.

## Hosted activation (owner action)

The frontend deploys ahead of the database. Until migration 00810 is
applied on the hosted Supabase project, whole country/province/division
saves are rejected by the old RPCs and the UI shows a clear
"not active on the server yet … migration 20261013000810" notice instead
of dropping the selection. District-or-narrower saves keep working.
Owner applies hosted migrations himself (e.g. `supabase db push` against
the linked hosted project, or paste the migration SQL in the SQL editor).

## Enforcement (migration 00860, 2026-12-27)

Operating areas are now enforced, not just stored. Coverage is whole-area
ancestry (`app_private.geo_contains` / `org_area_covers`): a stored area
covers itself and everything inside it, and the country node covers
province → division → district → taluka → narrower (the standalone country
root previously contained nothing downstream, so whole-country projects
could not have district collection/focal areas or area recruitment;
`profile_in_area` has the same fix).

Server-enforced consumers, with clear errors:

- Project geography: organization project-draft save, draft publish and
  direct `create_survey_project` (via `materialize_survey_project`) must lie
  within the organization's declared operating areas. Whole Sindh covers a
  Sindh district project; a district organization cannot run a
  whole-division (or whole-country) project.
- Focal areas (`assign_project_staff`) and survey collection scope
  (`set_survey_assignment_scope`) must lie within both the project area and
  the organization's operating areas.
- The project-draft UI pre-checks coverage against the organization's areas
  and explains the refusal before saving; the server check is the authority.

Existing data: enforcement applies on create/update only. Legacy projects,
focal areas and collection areas outside declared operating areas are never
deleted or rewritten; `organization_area_compliance(org)` flags them (and
organizations with no declared structured areas, which are flagged rather
than silently blocked until areas are declared). Once areas are declared
they cannot be cleared back to zero to bypass enforcement — replace them
with the areas the organization actually operates in. Application-approved
organizations always declare at least one area.

Hosted activation: until the owner applies migration
`20261013000860_identity_operating_areas_enforcement.sql` (`supabase db
push`), the hosted database keeps pre-00860 behavior and the frontend
pre-checks degrade gracefully (server errors still surface unchanged).
