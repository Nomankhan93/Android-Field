# GPS Governance (D10a) — migration 00830

Real GPS remains **OFF**. This package builds governance before activation.
Migration `20261013000830_gps_governance_d10a_consent_retention.sql` must be
applied on the hosted database by the owner (`npx supabase db push`) before
enforcement activates there. The frontend degrades gracefully before that
(exact-GPS banner explains the gate; break-glass shows a migration-pending
error). No retention job is scheduled by this package.

## Exact-GPS access model (D10a)

| Role | Exact coordinates + location notes |
|---|---|
| Worker | Own evidence only; peers never (R238-28) |
| Area focal person | Inside assigned area only |
| Project manager | Own project only |
| Organization admin | Only with an explicit, expiring capability grant approved by a platform admin (`grant_exact_gps_capability`, default off, max 365 days, revocable) |
| Platform roles (admin / super_admin / survey_manager) | No standing access. Break-glass only: `request_exact_gps_break_glass` with a recorded reason (min 10 chars), time-boxed 5–240 minutes, project-scoped |

Enforced server-side in `field_operations_map_page`, `attendance_workspace`,
the survey response read RPCs (00840, docs/SURVEY-REDACTION-QUARANTINE.md),
`attendance_session_detail`, and the `assignment_session_locations` RLS
policy. Oversight roles without exact access still receive rows with
coordinates/notes redacted. The legacy bulk RPC `field_operations_map`
(5,000 rows/call, no UI caller) is revoked from `authenticated`.

Every exact read of another person's coordinates writes an append-only
`exact_gps_read_audit` row (actor, project, organization, surface, access
level, break-glass reason where applicable, exact row count). Capability
grants/revokes and break-glass openings also write `audit_events`.

Known residual: survey response review reads `survey_responses.answers`
directly under existing reviewer RLS, so a reviewer opening a response can
still see its GPS answer. Gating that surface needs a redacting response
RPC refactor and is tracked as follow-up; map/attendance/RPC surfaces and
the location table are gated here.

## Consent wiring

- `gps_attendance`: latest ledger event is read at capture, map display,
  and policy. A withdrawn worker is never required to provide location
  (effective policy `not_required`), coordinates are never stored for them
  even if a client sends them, attendance proceeds on alternative evidence
  (workday note + reviewer decision), and their historical points are not
  plotted to others. The worker can still see their own evidence.
- `survey_participation`: after beneficiary withdrawal, survey coordinates
  are not plotted to anyone on the map. Existing responses are retained;
  retention/legal process governs deletion.

## Photo EXIF

Photo/image uploads are metadata-stripped client-side before staging,
hashing, and storage (`src/lib/exifStrip.ts`: canvas re-encode baking
orientation where available, byte-level JPEG APP1/PNG chunk removal as
fallback, fail-closed for images). The quarantine SHA-256 therefore pins
stripped bytes. Client stripping is bypassable by a modified client;
server-side metadata scanning in quarantine is a future layer. Attendance
exact coordinates are never sent to an external map site.

## Coordinate retention mechanism

New retention classes `survey_gps_raw` and `case_gps_raw` (365 days,
consistent with `attendance_gps_raw`): raw survey GPS answer coordinates
and case follow-up visit coordinates are nulled, records/aggregates
preserved, legal holds respected, dry-run by default, deletion proofs
written. **The 365-day GPS retention period still awaits explicit owner
confirmation** (pending 2.45 decision), and no scheduling is enabled —
activation and scheduling happen only after that confirmation.
