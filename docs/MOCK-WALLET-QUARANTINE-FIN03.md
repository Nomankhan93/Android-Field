# Mock wallet quarantine (FIN-03, migration 00850)

Pre-2.46 containment for the finance/payments audit HIGH finding 1
(2026-12-27): a mock-verified e-wallet could reach real manual payout, and
mock provider success wrote real payable payment events. Real money stays
OFF and 2.46 is not started by this change.

Migration `20261013000850_mock_wallet_quarantine_fin03.sql` (head 00850,
114 migrations) must be applied on the hosted database by the owner
(`supabase db push`) before server enforcement activates there. The
frontend already flags mock wallets as quarantined and disables the money
actions before the push, deriving quarantine from `verification_mode`.

## Design

- `verification_mode` gains the reserved value `production`. Payable means
  status `verified` + mode `production` + `verified_at` +
  `verification_reference`. No application RPC can mint production
  provenance: a trigger refuses non-internal inserts/updates that set a
  non-mock mode and resets mode to `mock` when a wallet (re-)enters
  pending/rejected/verified through app roles, so mock re-verification
  cannot silently upgrade a wallet. Only `service_role` / a direct database
  login can set it today (synthetic fixtures and owner repair, the FIN-01
  caller distinction). The real provider/manual verification path is a 2.46
  decision and must amend the trigger deliberately; production verification
  remains unavailable until then.
- Every money step re-checks provenance server-side: withdrawal request,
  manual approve, manual start-processing and manual settle assert in the
  RPCs, and insert triggers on withdrawals, allocations, manual operations
  (approval/processing/settlement) and allocation/mock payment events refuse
  bypass writes through application roles. Error: "Mock-verified e-wallet is
  quarantined: mock verification cannot move real ledger money (FIN-03)".
  Refusals also raise a server-log WARNING; an audit row cannot survive the
  raising transaction, so none is faked.
- Mock provider `succeeded` can no longer write payment events. Mock
  enrollment/verification/activation, processing, failure and reversal
  simulation remain for synthetic testing. Legacy in-flight mock
  withdrawals are preserved and flagged quarantined in worker/ops UI; they
  can be cancelled, failed or reversed (unwind), never approved, started,
  settled or mock-succeeded.
- Manual settlement policy defaults off and the existing policy row is
  switched off by the migration; finance must deliberately re-enable it
  once a production verification path exists. Quarantine applies either way.

## Limits

- Until the owner pushes 00850, hosted enforcement is the old behaviour;
  only the UI containment is live. Do not enable the sandbox or manual
  settlement on the hosted database in the meantime.
- `service_role`/direct-login writes remain total-trust paths by design.
- This does not decide the 2.46 payout fork, provider, or manual
  verification procedure, and does not un-quarantine any existing wallet.
