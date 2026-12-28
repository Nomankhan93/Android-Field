# Closure unification + organization document quarantine (00870)

Migration `20261013000870_closure_unification_org_document_quarantine.sql`
(head 00870/116). Owner applies hosted with `supabase db push`; the
frontend degrades gracefully until then (legacy reserve signatures are
retried only when the hosted service reports the new RPCs missing, and
documents then behave as labelled legacy-unscanned).

## Closure: one state machine

- `close_survey_project(p_id)` no longer sets `status='closed'` directly.
  It delegates to the canonical
  `advance_project_closure(p_id,'collection_closed',note,closure_version)`
  transition, so state, version, closure event, locks and the
  organization-scoped audit row are identical on every close path.
- Authority is `can_manage_project` (platform survey managers, NGO admin,
  project manager) — the same as the canonical transition.
- Double-close is idempotent: already at/past `collection_closed` is a
  no-op. Projects closed by the legacy RPC before this migration
  (`status='closed'`, closure state still `open`) are healed into the
  state machine on the next close call.
- Collection closure has no operational blockers by design: responses
  remain reviewable after collection stops. Blockers gate the later
  `operational_completed` / `financially_reconciled` / `fully_closed`
  transitions, unchanged. FL-F02 reopen idempotency is untouched.
- UI: the survey project workspace "Close collection" action and the
  funding workspace closure action now call the same canonical RPC; the
  survey dialog shows current closure state and outstanding later-stage
  blocker count.

## Organization documents: quarantine

Application documents (`partner_ngo_application_documents`) and compliance
documents (`organization_compliance_documents`) follow the volunteer
(00780) / survey-capture (00820, 00840) quarantine model:

- Reserve requires a client SHA-256 pin (`p_sha256`); the compliance UI
  now runs magic-byte validation (`validateFile`) and EXIF stripping
  before hashing, like the application wizard already did. Declared
  `file.type` is no longer trusted.
- Finish lands in `state='quarantined'`, `scan_status='pending'`
  (idempotent retry). Download is blocked at three layers — storage
  policy, download-path RPC (explicit quarantine error), and UI — for
  applicant/uploader and reviewer alike. Previously application-document
  storage reads were not state-gated at all.
- Release: reviewer only, never the uploader/applicant, reason 5–1000
  required, stored object must exist. A verified-hash mismatch flags
  `hash_mismatch`/`scan_status='fail'` and stays quarantined; clearing a
  flagged mismatch requires a verified hash matching the pin.
- Scan results: `record_*_scan_result` RPCs are service-role only for a
  future scanner provider. No provider is wired; manual reviewer release
  is the de-facto scanner, and the UI labels it as such.
- Review of a quarantined document is refused. Application submission
  accepts quarantined registration proof (evidence may be submitted
  quarantined, survey precedent); organization approval is blocked while
  any document is uploading/quarantined/deleting.
- Pre-existing ready documents keep the labelled `legacy_unscanned`
  status and remain downloadable/approvable; they are never presented as
  scanned. In-flight uploads finish into quarantine.
- Compliance documents gained a delete pair
  (`begin/finish_organization_document_delete` + storage delete policy)
  so quarantined/failed documents are removable instead of stuck.
- Append-only `organization_document_quarantine_events` records
  quarantined / hash_mismatch / manual_release / scan_pass / scan_fail.

Residual, plainly: SQL cannot read storage bytes, so the hash pin and
magic-byte mime are client-attested; a modified client can pin a hash of
different bytes. Only a server-side scanner/finalizer closes that, which
remains a provider decision. Real-ID intake, real GPS and real money
stay OFF; 2.46 is not started by this change.
