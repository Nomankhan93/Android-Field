# Survey response redaction + content-bound quarantine (00840)

Migration `20261013000840_survey_response_redaction_content_quarantine.sql`
(head 00840, 113 migrations) implements Recommendations 1+2 of the complete
surveys audit (2026-12-27). It must be applied on the hosted database by
the owner (`supabase db push`); the frontend degrades gracefully before
that (metadata-only response view with a notice, previous attachment flow).
Real GPS/ID/money stay OFF; 2.46 untouched.

## Package 1 — response-read redaction (H-1)

- Direct authenticated SELECT on raw `survey_responses.answers`,
  `consent`, `identity_snapshot`, `survey_response_revisions.snapshot`,
  `consent_ledger.detail`, and `survey_capture_files.consent` /
  `request_fingerprint` is revoked (column privileges). Metadata columns
  stay selectable under existing row policies for counts/queues/dashboards.
- Reads go through definer RPCs `survey_responses_page`,
  `survey_response_detail`, `survey_response_revisions_page`.
- Exact GPS (latitude/longitude), identity and phone answers, household
  birth dates, consent representative/relationship, and the identity
  snapshot are nulled/stripped unless the reader is the collector of
  record or D10a exact-authorized for that row: project manager of own
  project, area focal inside assigned area, org capability grant, or
  platform break-glass session (00830 helpers). Platform/org reviewers
  without break-glass/capability get redacted content.
- Exact reads by non-collectors write `exact_gps_read_audit` rows
  (surfaces `survey_response_list` / `survey_response_detail` /
  `survey_response_revisions`, grouped by access level).
- Consent-withdrawn semantics: non-collector reviewers keep row metadata
  with `consent_withdrawn=true` but all answer/consent/identity content
  is redacted; exact authorization does not override withdrawal; approval
  is blocked. The collector of record retains own content for correction
  or re-consent handling. Responses are never silently deleted.
- UI: project detail list/detail/revisions use the RPCs; dashboards and
  NeedsPanel select metadata columns only. Pre-migration the UI shows
  metadata with a fallback notice and hides answers (no crash, edit of
  redacted rows disabled).

## Package 2 — content-bound quarantine (H-2)

- Capture lifecycle: `reserved` → upload bytes → `finalized` →
  scan pass / manual release. `finalize_survey_capture_file` requires
  the storage object to exist with the reserved size/mime, the
  client-computed sha256 re-attested and matching the reservation pin,
  and the magic-byte mime claim (detected client-side from bytes at
  staging) matching the reserved type.
- Manual release and scan pass require finalized content; scan pass also
  requires the scanner-computed hash matching the pin. Storage INSERT
  is refused once a capture leaves `reserved`+`pending`+unbound, so
  reserve → release → upload-arbitrary-bytes fails at both steps.
- Single-use binding: a capture referenced by a response binds to that
  response/person at first save; reuse in another response or for
  another person is refused. Same-response edits/replays keep the binding.
- `legacy_unscanned` captures are not approvable until a reviewer
  explicitly acknowledges (checkbox + reason in UI,
  `p_acknowledge_legacy`) and releases them with object existence
  verified. They remain viewable, labelled, until then.
- Backfill: existing captures with a matching storage object become
  `finalized` (or stay `legacy`); released/scan-passed captures with no
  object are re-quarantined to `pending` until finalized and re-released.
  Already-referenced captures are bound to their response/person.

## Honest residuals

- Supabase SQL cannot read storage bytes. The sha256 and magic-byte
  values are client attestations checked for consistency (pin match,
  object existence, size/mime metadata), not server-computed from bytes.
  A malicious collector using the storage API directly with a false hash
  claim is not detected server-side. Closing that needs a server-side
  scanner/finalizer that reads bytes — a provider decision, not invented
  here.
- There is no scanner in the repo: manual reviewer release remains the
  scanner, eyes open. Reviewers release finalized evidence they cannot
  download while quarantined; the release reason is the attestation.
- EXIF stripping remains client-side only.
- Registry person rows (name/birth date) remain readable by reviewers
  under existing policies; this package redacts response content, not
  the registry directory.
