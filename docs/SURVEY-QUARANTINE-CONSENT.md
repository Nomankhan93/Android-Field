# Survey capture quarantine + consent ledger (H1/H2, migration 00820)

> Superseded in part by 00840 (content-bound quarantine, single-use
> binding, legacy acknowledgement): see docs/SURVEY-REDACTION-QUARANTINE.md.

Closes survey-templates audit findings H1 (quarantine bypass) and H2
(consent ledger disconnected), 2026-12-27.

## H1 — Survey photo/document quarantine

- Every new survey capture reservation (`reserve_survey_capture_file`,
  `reserve_offline_capture_file`) starts `scan_status='pending'`
  (quarantined), with a client-computed SHA-256 pin when the client
  sends `p_sha256` (current client always does; hash computed at
  staging from bytes in hand, persisted in the device attachment
  record, replayed reservations pin on sync). Omitting the hash does
  not bypass quarantine.
- Download/view is blocked at three layers: storage policy
  (`can_access_capture_file` read branch — authoritative, blocks
  direct signed-URL creation), `authorize_survey_capture_view`
  (explicit quarantine error), and the UI (label + blocked state).
- Release: `release_survey_capture_from_quarantine` by a project/area
  reviewer, never the collector, reason required; hash-mismatch
  semantics mirror volunteer documents (00780). Future scanner:
  `record_survey_capture_scan_result`, service-role only.
- Save/submit accepts quarantined evidence (offline field workflow);
  response **approval** is blocked while referenced evidence is
  pending/fail/hash-mismatched. Correction/rejection remain available.
- Pre-00820 captures grandfather as `legacy_unscanned`, labelled in
  UI, still downloadable; since 00840 they are not approvable until a
  reviewer explicitly acknowledges and releases them. Queued pre-00820 reservations replayed by
  the new client get pinned + quarantined before upload.
- Append-only `survey_capture_quarantine_events` + audit events.

## H2 — Survey consent in the consent ledger

- `save_survey_response` writes a beneficiary `survey_participation`
  grant to `consent_ledger`, version pinned to the project
  `consent_version`, linked to response/project/template; guardian
  rule unchanged; duplicate grants suppressed on draft edits; a save
  after withdrawal appends a re-consent grant.
- `withdraw_survey_consent(response, reason)` appends a withdrawal
  (project manager/NGO admin/survey manager/platform admin, or the
  original collector). Idempotent. Existing responses are **not**
  silently deleted; retention/legal process governs deletion.
- Direct ledger INSERT tightened: any-active-user beneficiary forgery
  removed; beneficiary rows come only from the definer RPCs. Account
  self-service (Privacy & consent panel) and organization-self remain;
  account-self cannot record survey/project purposes.
- Collector-of-record and project managers can read beneficiary rows
  linked to their responses.

## Activation

Migration `20261013000820_survey_capture_quarantine_consent_ledger.sql`
must be applied by the owner on the hosted database
(`supabase db push`). Until then the frontend degrades gracefully:
uploads use the previous reservation signature, attachments show the
migration-pending notice, and consent continues in the response
snapshot only.
