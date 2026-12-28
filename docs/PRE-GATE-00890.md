# Pre-gate migration 00890 — grants, RLS codification, hot FK indexes, pgcrypto

Migration: `20261013000890_pre_gate_grants_rls_hot_fk_indexes.sql`
(head 00890, 118 migrations). Source: database audit A1/A4/A5/C-5/C-10
and Supabase lints audit, both 2026-12-28. Repo-only until the owner
runs `supabase db push`; no hosted mutation was made by this change.

## Scope (only these four)

1. **Append-only at the grant layer.** Revoke from
   `anon, authenticated` the residual grants kept via Supabase default
   privileges on 7 tables: DELETE on all 7 (`mfa_audit_events`,
   `mfa_recovery_requests`, `consent_ledger`, `retention_policies`,
   `legal_holds`, `retention_deletion_proofs`,
   `survey_capture_quarantine_events`), plus UPDATE on the 5 where it
   was never explicitly granted. UPDATE is kept on
   `mfa_recovery_requests` and `legal_holds` — both have an explicit
   `grant select, insert, update` and a live admin UPDATE policy
   (recovery admin review, legal-hold release), verified legitimate
   paths. RLS already blocked the revoked paths (no DELETE policy
   anywhere, no UPDATE policy on the 5); now a future permissive
   policy cannot silently activate the grant. Frontend writes are
   INSERT/SELECT only (`consentLedger.ts`, `mfaStepUp.ts`); everything
   else runs in SECURITY DEFINER RPCs as owner (including retention
   deleting `consent_ledger` rows). Column-scoped consent
   SELECT/INSERT grants are untouched.
2. **RLS codification.** `enable row level security` on
   `app_private.wallet_capabilities` and
   `app_private.project_closure_finalization_guards`. Hosted already
   had RLS on both (2026-12-28 advisor export, F3 list); migrations
   never enabled it, so a fresh replay diverged. No policies added —
   deny-all preserved.
3. **Hot FK indexes only (73).** Plain btrees for scope/operational
   FKs verified in catalog replay to have no index with the FK column
   leading: `organization_id` ×23, `project_id` ×12,
   `survey_project_id` ×1, `geography_id` ×8,
   `collection_geography_id` ×4, `assignment_id` ×5, `person_id` ×3,
   `user_id` ×3, `collector_id` ×3, `wallet_id` ×2, `template_id` ×2,
   and `applicant_user_id` (the one unindexed CASCADE), `withdrawal_id`,
   `unit_id`, `response_id`, `broadcast_id`, `document_id`,
   `verification_id` ×1 each. Attribution FKs (`actor_id`,
   `created_by`, `reviewed_by`, other `*_by`, ~174) stay unindexed by
   design; no unused indexes dropped (zero-traffic stats are not
   evidence of waste).
4. **pgcrypto pin.** Withdrawal PIN hashing probes
   `extensions.crypt/gen_salt`, then `public.*`, failing closed if
   absent — but no migration created the extension. 00890 creates it
   in the `extensions` schema when the extension is available
   (no-op on hosted Supabase, where it is pre-installed) and skips
   with a notice where the binary is unavailable (local PGlite
   replay), keeping PIN capability fail-closed there.

## Explicitly not done

SECURITY DEFINER EXECUTE revokes (RPC-only architecture — revoking
would break every write path), policies on deny-all tables,
unused-index drops, `auth_rls_initplan` policy rewrites (own tested
migration later), quarantine status constraints and redundant-index
drops from the audit package (not in the approved 00890 scope).

## Verification

`scripts/test-pre-gate-00890.mjs` (in `npm test`): simulates the
hosted default-privilege residue, applies 00890, asserts grant
revocation + preserved SELECT/INSERT paths, RLS enabled with zero
policies, all 73 indexes present/valid, pgcrypto pin or fail-closed
path, authenticated DELETE negative attempts on all 7 tables and UPDATE
negative attempts on the 5,
and legitimate consent insert / retention read still working.
