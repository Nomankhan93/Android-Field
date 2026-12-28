# Consent-ledger hardening + fix-now package — migration 00880

External-audit fix-now package (owner-approved 2026-12-28). Migration
`20261013000880_consent_ledger_hardening_org_doc_delete.sql` is repo-only
until the owner applies it hosted (`npx supabase db push`); the frontend
degrades gracefully before that. Real GPS/ID/money remain OFF, retention
scheduling remains unscheduled and must not start before 00880 lands
hosted, PKCE and server AAL2 remain deferred (2.46).

## Consent ledger

- Direct authenticated INSERT is column-scoped: `created_at`, `detail`
  and `id` are server-filled and supplying them fails closed. A
  future-dated `granted` can no longer defeat a later withdrawal, and a
  backdated `withdrawn` can no longer defeat the 1-year proof period.
- The insert policy has no bare `is_admin()` forge branch; account-self
  rows must be organization/related-record free. Beneficiary rows come
  only from definer RPCs (survey grant, `withdraw_survey_consent`).
  Admin-recorded consent, if ever needed, must be a definer RPC with
  reason + audit row, not a policy branch.
- `detail` is bounded (JSON object, ≤4 KiB) and organization-subject
  rows must be coherent, for every writer. Definer RPC writers run as
  owner and are unaffected by the authenticated grant change;
  `service_role` keeps grant-all as the deliberate backfill path and can
  still backdate — by design, documented here.
- Latest-event ordering is append order (`id`) in the GPS/survey
  helpers, retention, and the frontend consent state, neutralizing any
  legacy dated rows.
- Retention grouping is organization-scoped: one organization's
  withdrawal never ages another organization's history for the same
  subject+purpose. Legacy org-tagged account rows and new null-org
  self rows form separate groups (retained longer — fail-safe).

## Org-document delete

Any org-settings user could begin a delete but only the uploader could
remove the storage object, stranding the document in `deleting`.
Delete access is now split from upload access
(`org_document_delete_access`), with a narrow SELECT-visibility policy
for `deleting` rows (DELETE … WHERE needs row visibility; the read
policy hid them, silently affecting 0 rows). Begin is idempotent and
begin/finish write `audit_events`.

## Frontend

- MFA step-up fails closed: only a hosted MFA-not-enabled error passes
  as allow-unavailable; any other check failure blocks the gated view
  with a retry (`check-failed` decision).
- Offline survey store resets its cached open promise on error.
- Crash guards: empty name/email avatar initial, corrupt retained
  funding request surfaces as needs-review (never silently cleared),
  identity-change load errors surface in Organization Settings.
- Route Suspense boundary sits below the topbar, so lazy first loads no
  longer unmount the topbar/mobile navigation.
