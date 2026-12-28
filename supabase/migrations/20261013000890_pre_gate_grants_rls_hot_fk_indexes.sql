-- 00890 pre-gate hardening (database audit A1/A4/A5/C-5/C-10 +
-- supabase-lints audit 2026-12-28). Scope is deliberately narrow:
--   1. Revoke residual authenticated grants on the 7 tables that kept
--      them via Supabase default privileges (created post-00500
--      without revoke-all-from-authenticated): DELETE on all 7, plus
--      UPDATE on the 5 where UPDATE was never explicitly granted
--      (mfa_audit_events, consent_ledger, retention_policies,
--      retention_deletion_proofs, survey_capture_quarantine_events).
--      RLS already blocks these paths (no DELETE policy exists
--      anywhere; no UPDATE policy on those 5); this makes append-only
--      hold at the grant layer too, so a future permissive policy
--      cannot silently activate the grant. UPDATE is deliberately
--      KEPT on mfa_recovery_requests and legal_holds: both have an
--      explicit grant select,insert,update and a live admin UPDATE
--      policy (mfa_recovery_admin_review 00760, legal_holds_admin_
--      release 00770) — verified legitimate app paths. No legitimate
--      path needs the revoked grants: frontend writes to these tables
--      are INSERT/SELECT only (consentLedger.ts, mfaStepUp.ts) and
--      every other write runs inside SECURITY DEFINER RPCs as the
--      table owner (including retention enforcement deleting
--      consent_ledger rows). Column-scoped SELECT/INSERT grants
--      (consent_ledger) and SELECT grants are untouched.
--   2. Codify ENABLE ROW LEVEL SECURITY on the two app_private
--      deny-all tables the migrations never enabled it on
--      (wallet_capabilities, project_closure_finalization_guards).
--      Hosted already reports RLS enabled on both (advisor export
--      2026-12-28, F3 list); this makes a fresh replay reproduce
--      hosted. No policies are added: deny-all is preserved.
--   3. Hot FK indexes only: 73 plain btrees for scope/operational
--      FKs (organization/project/geography family, assignment,
--      person, user, collector, wallet/withdrawal/unit/template/
--      response/broadcast/document/verification parents, and the
--      one unindexed CASCADE partner_ngo_application_documents.
--      applicant_user_id) verified to have no existing index with
--      the FK column leading (PK/unique/composite leading column
--      checked in catalog replay). Attribution FKs (actor_id,
--      created_by, reviewed_by, *_by, ~174) are intentionally left
--      unindexed; no unused indexes are dropped.
--   4. Pin pgcrypto: withdrawal PIN hashing probes
--      extensions.crypt/gen_salt then public.crypt/gen_salt and
--      fails closed if absent (20261008000900), but no migration
--      ever created the extension. Create it in the extensions
--      schema when available; a no-op where hosted Supabase has it
--      pre-installed, and skipped with a notice where the extension
--      binary is unavailable (local PGlite replay) so replay stays
--      green while PIN capability keeps failing closed there.
-- Explicitly NOT in this migration: SECURITY DEFINER EXECUTE
-- revokes (RPC-only architecture), policies on deny-all tables,
-- unused-index drops, auth_rls_initplan policy rewrites.

-- 1. Append-only at the grant layer: DELETE on all 7, residual
-- UPDATE on the 5 without an explicit UPDATE grant/policy.
revoke update, delete on public.mfa_audit_events from anon, authenticated;
revoke delete on public.mfa_recovery_requests from anon, authenticated;
revoke update, delete on public.consent_ledger from anon, authenticated;
revoke update, delete on public.retention_policies from anon, authenticated;
revoke delete on public.legal_holds from anon, authenticated;
revoke update, delete on public.retention_deletion_proofs from anon, authenticated;
revoke update, delete on public.survey_capture_quarantine_events from anon, authenticated;

-- 2. RLS codification for the two app_private deny-all tables.
alter table app_private.wallet_capabilities enable row level security;
alter table app_private.project_closure_finalization_guards enable row level security;

-- 4. pgcrypto pin (before indexes; order is immaterial).
do $$
begin
  if exists (select 1 from pg_available_extensions where name = 'pgcrypto') then
    create schema if not exists extensions;
    create extension if not exists pgcrypto with schema extensions;
  else
    raise notice 'pgcrypto not available in this environment; PIN hashing remains fail-closed';
  end if;
end $$;

-- 3. Hot FK indexes (73).
create index assignment_work_sessions_org_fk on public.assignment_work_sessions(organization_id);
create index assistance_distribution_deliveries_person_fk on public.assistance_distribution_deliveries(person_id);
create index assistance_distribution_deliveries_project_fk on public.assistance_distribution_deliveries(project_id);
create index assistance_distribution_plans_geo_fk on public.assistance_distribution_plans(geography_id);
create index assistance_distribution_plans_project_fk on public.assistance_distribution_plans(project_id);
create index assistance_entries_project_fk on public.assistance_entries(project_id);
create index assistance_requests_person_fk on public.assistance_requests(person_id);
create index assistance_requests_project_fk on public.assistance_requests(project_id);
create index audit_events_org_fk on public.audit_events(organization_id);
create index beneficiary_case_assignment_events_assignment_fk on public.beneficiary_case_assignment_events(assignment_id);
create index beneficiary_case_assignments_geo_fk on public.beneficiary_case_assignments(geography_id);
create index beneficiary_case_assignments_org_fk on public.beneficiary_case_assignments(organization_id);
create index beneficiary_case_followups_person_fk on public.beneficiary_case_followups(person_id);
create index beneficiary_cases_geo_fk on public.beneficiary_cases(geography_id);
create index e_wallet_provider_events_withdrawal_fk on public.e_wallet_provider_events(withdrawal_id);
create index e_wallet_verification_events_wallet_fk on public.e_wallet_verification_events(wallet_id);
create index e_wallet_withdrawal_allocations_assignment_fk on public.e_wallet_withdrawal_allocations(assignment_id);
create index e_wallet_withdrawal_allocations_org_fk on public.e_wallet_withdrawal_allocations(organization_id);
create index e_wallet_withdrawal_allocations_project_fk on public.e_wallet_withdrawal_allocations(project_id);
create index e_wallet_withdrawals_wallet_fk on public.e_wallet_withdrawals(wallet_id);
create index exact_gps_break_glass_sessions_org_fk on public.exact_gps_break_glass_sessions(organization_id);
create index exact_gps_break_glass_sessions_project_fk on public.exact_gps_break_glass_sessions(project_id);
create index exact_gps_capability_grants_user_fk on public.exact_gps_capability_grants(user_id);
create index exact_gps_read_audit_org_fk on public.exact_gps_read_audit(organization_id);
create index exact_gps_read_audit_project_fk on public.exact_gps_read_audit(project_id);
create index finance_payable_event_links_assignment_fk on public.finance_payable_event_links(assignment_id);
create index finance_payable_event_links_org_fk on public.finance_payable_event_links(organization_id);
create index finance_payable_event_links_unit_fk on public.finance_payable_event_links(unit_id);
create index financial_legacy_exposures_org_fk on public.financial_legacy_exposures(organization_id);
create index financial_mutation_requests_org_fk on public.financial_mutation_requests(organization_id);
create index financial_reservation_events_org_fk on public.financial_reservation_events(organization_id);
create index identity_records_document_fk on public.identity_records(document_id);
create index identity_records_org_fk on public.identity_records(organization_id);
create index independent_verification_events_verification_fk on public.independent_verification_events(verification_id);
create index independent_verifications_org_fk on public.independent_verifications(organization_id);
create index notifications_broadcast_fk on public.notifications(broadcast_id);
create index notifications_org_fk on public.notifications(organization_id);
create index notifications_project_fk on public.notifications(project_id);
create index organization_areas_geo_fk on public.organization_areas(geography_id);
create index organization_compliance_documents_org_fk on public.organization_compliance_documents(organization_id);
create index organization_invitations_user_fk on public.organization_invitations(user_id);
create index partner_ngo_application_documents_applicant_fk on public.partner_ngo_application_documents(applicant_user_id);
create index partner_ngo_applications_org_fk on public.partner_ngo_applications(organization_id);
create index project_closure_events_org_fk on public.project_closure_events(organization_id);
create index project_closure_finalization_guards_project_fk on app_private.project_closure_finalization_guards(project_id);
create index project_documents_org_fk on public.project_documents(organization_id);
create index project_funding_commitments_org_fk on public.project_funding_commitments(organization_id);
create index project_recruitment_envelopes_org_fk on public.project_recruitment_envelopes(organization_id);
create index registry_households_geo_fk on public.registry_households(geography_id);
create index registry_match_decisions_project_fk on public.registry_match_decisions(project_id);
create index survey_assignments_coll_geo_fk on public.survey_assignments(collection_geography_id);
create index survey_capture_files_coll_geo_fk on public.survey_capture_files(collection_geography_id);
create index survey_capture_files_collector_fk on public.survey_capture_files(collector_id);
create index survey_capture_quarantine_events_collector_fk on public.survey_capture_quarantine_events(collector_id);
create index survey_capture_quarantine_events_project_fk on public.survey_capture_quarantine_events(project_id);
create index survey_project_drafts_geo_fk on public.survey_project_drafts(geography_id);
create index survey_project_drafts_template_fk on public.survey_project_drafts(template_id);
create index survey_projects_geo_fk on public.survey_projects(geography_id);
create index survey_projects_org_fk on public.survey_projects(organization_id);
create index survey_projects_template_fk on public.survey_projects(template_id);
create index survey_responses_coll_geo_fk on public.survey_responses(collection_geography_id);
create index survey_responses_collector_fk on public.survey_responses(collector_id);
create index survey_save_receipts_project_fk on public.survey_save_receipts(project_id);
create index survey_save_receipts_response_fk on public.survey_save_receipts(response_id);
create index volunteer_shortlists_user_fk on public.volunteer_shortlists(user_id);
create index work_amendment_funding_holds_assignment_fk on public.work_amendment_funding_holds(assignment_id);
create index work_amendment_funding_holds_org_fk on public.work_amendment_funding_holds(organization_id);
create index work_applications_survey_project_fk on public.work_applications(survey_project_id);
create index work_assignments_coll_geo_fk on public.work_assignments(collection_geography_id);
create index work_contract_reservations_org_fk on public.work_contract_reservations(organization_id);
create index work_invitations_org_fk on public.work_invitations(organization_id);
create index work_opportunities_geo_fk on public.work_opportunities(geography_id);
create index work_payable_receipts_assignment_fk on public.work_payable_receipts(assignment_id);
