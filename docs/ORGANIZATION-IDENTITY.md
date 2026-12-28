# Organization identity — uniqueness and re-verification

Migration `20261013000860_identity_operating_areas_enforcement.sql`
(organizations/projects audit HIGH 2, owner decision 2026-12-27).

## Uniqueness

Normalized organization **name** (trimmed, lower-cased, whitespace
collapsed) and **registration number** (upper-cased, non-alphanumerics
removed, so `SRF-2026-01` = `srf 2026/01`) are unique among **active and
pending** organizations. Enforced server-side, with advisory locks on the
normalized keys, at every identity-creating step:

- Partner NGO application **submit** — also refused when another already
  *submitted* application uses the same name/registration.
- Partner NGO application **approval** — re-checked, so an organization
  created after submission still blocks a duplicate approval.
- Staff `save_organization` create/edit (platform admin) and organization
  settings identity correction (platform admin).
- Identity-change request creation and approval (below).

Partial unique indexes (`organizations_identity_name_unique`,
`organizations_identity_registration_unique`) are created by the migration
when existing data is already clean. If legacy duplicates exist, the
migration still succeeds, raises a notice, and RPC checks keep refusing new
duplicates; resolve the legacy duplicates, then create the indexes.
Legacy duplicate rows are never auto-merged or deleted.

`organization_identity_conflicts(name, registration, exclude_org)` is the
UI pre-check (booleans only); the RPC checks remain the authority. Before
migration 00860 is applied on the hosted database the pre-check is absent
and the UI proceeds without it (graceful degradation); duplicate refusal
starts when the owner applies the migration.

## Post-approval identity changes require re-verification

An `ngo_admin` (or `ngo_manager`) can no longer rename/re-register an
approved organization silently:

- `save_organization_settings` / staff `save_organization` refuse
  name/registration changes from non-admin callers with a clear reason.
  Contact details still save with the current identity.
- `request_organization_identity_change(org, name, registration, reason)`
  records a **pending** request (one per organization); the current
  identity stays in effect.
- `review_organization_identity_change(id, decision, note, version)` —
  platform `admin`/`super_admin`/`ngo_manager`, never the requester and
  never an active member of the organization — approves (duplicate-checked,
  then applied) or rejects. Request and decision are audit-logged with
  old/new name and registration, and the requester is notified.

Platform `admin`/`super_admin` may still correct identity directly through
staff/settings saves; those changes are duplicate-checked and audit-logged
with previous and new values.

## No direct-create bypass

`save_organization` creation is platform-admin only. An `ngo_manager`
cannot create an active organization or flip an organization's status
through the staff form, bypassing application/document review — new
organizations route through the Partner NGO application and approval flow.
`ngo_manager` staff edits are limited to contact fields; status transitions
by platform admins follow a constrained map (no `active → pending` or
`suspended → pending` resets).

## Hosted activation (owner action)

The frontend deploys ahead of the database. Until migration 00860 is
applied on the hosted Supabase project (`supabase db push` by the owner),
the new RPCs are absent: identity-change requests and duplicate pre-checks
show a clear "not active on the server yet" notice, and existing flows keep
their pre-00860 behavior. No hosted data is changed by deploying the
frontend.
