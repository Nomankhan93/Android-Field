// UI/UX quick wins: friendly error mapping, money/destructive confirmations,
// org wizard save-before-submit, truthful sync labels.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { friendlyError, userFacingError } from '../src/lib/observability.ts';
import { isApplicationDraftDirty, submitWithSaveFirst } from '../src/features/organizations/applicationDraft.ts';
import { deriveSyncLabel } from '../src/features/surveys/syncStatusLabel.ts';

const read = (path) => readFileSync(path, 'utf8');
const pkg = JSON.parse(read('package.json'));
let passed = 0;
const ok = async (name, fn) => { await fn(); passed += 1; console.log(`PASS ${name}`); };

// Raw detail must go to diagnostics/console only; capture it here.
const logged = [];
const originalError = console.error;
console.error = (...args) => logged.push(args);

await ok('uiux quick-wins test is registered', () => {
  assert.equal(pkg.scripts['test:uiux-quick-wins'],
    'node --experimental-strip-types scripts/test-uiux-quick-wins.mjs');
  assert.ok(pkg.scripts.test.includes('test:uiux-quick-wins'));
});

await ok('constraint/RLS/PostgREST internals are mapped, never shown raw', () => {
  const cases = [
    [{ code: '23505', message: 'duplicate key value violates unique constraint "accounts_email_key"' }, /already exists/],
    [{ code: '23503', message: 'update or delete on table "x" violates foreign key constraint "y"' }, /linked to other records/],
    [{ code: '23514', message: 'new row for relation "t" violates check constraint "c"' }, /not allowed/],
    [{ code: '23502', message: 'null value in column "name" of relation "t" violates not-null constraint' }, /required information is missing/],
    [{ code: '42501', message: 'new row violates row-level security policy for table "survey_responses"' }, /access has changed/],
    [{ code: '22P02', message: 'invalid input syntax for type uuid: "abc"' }, /invalid format/],
    [{ code: 'PGRST202', message: 'Could not find the function public.foo in the schema cache' }, /not available yet/],
    [{ code: 'PGRST116', message: 'JSON object requested, multiple (or no) rows returned' }, /could not be found/],
    [{ code: '40001', message: 'could not serialize access due to concurrent update' }, /at the same time/],
    [new Error('relation "public.secret_table" does not exist'), /not available yet|Something went wrong/],
    [{ status: 503, message: 'upstream connect error' }, /server could not complete/],
    [{ code: 'PGRST301', message: 'JWT expired' }, /sign-in session/],
    [new Error('Failed to fetch'), /could not reach the server/],
  ];
  for (const [error, expected] of cases) {
    const shown = friendlyError(error);
    assert.match(shown, expected, shown);
    assert.doesNotMatch(shown, /constraint|row-level|relation|schema cache|uuid|JWT|upstream/i, shown);
  }
  assert.ok(logged.length > 0, 'suppressed raw detail is logged to diagnostics');
});

await ok('known domain errors keep their clear server wording', () => {
  const domain = [
    'Document is quarantined pending scan or reviewer release and cannot be downloaded',
    'Mock-verified e-wallet is quarantined: mock verification cannot move real ledger money (FIN-03); approval refused until production wallet verification exists',
    'An active or pending organization with this registration number already exists. Duplicate registration numbers are not allowed.',
    'Opportunity is outside your registered work area',
    'Case closure blocked by unresolved operational work: 3 open tasks',
    'Consent for this response has been withdrawn; approval is blocked',
    'Whole country/province/division operating areas are not active on the server yet. Your selection was not saved — it will work after the pending database update (migration 20261013000810) is applied.',
  ];
  for (const message of domain) {
    assert.equal(friendlyError({ code: 'P0001', message }), message);
    // Also when the code was lost (wrapped/stored).
    assert.equal(friendlyError(new Error(message)), message);
    assert.equal(friendlyError(message), message);
  }
});

await ok('deliberate raises and client-authored errors pass through; unknown falls back', () => {
  assert.equal(friendlyError({ code: 'P0001', message: 'Enter a moderation reason of at least 3 characters.' }),
    'Enter a moderation reason of at least 3 characters.');
  assert.equal(friendlyError(new Error('Choose a supporting document before uploading.')),
    'Choose a supporting document before uploading.');
  assert.equal(friendlyError({ weird: true }), 'Something went wrong. Please try again, and contact support if it keeps happening.');
  assert.equal(userFacingError({ weird: true }, 'Custom fallback.'), 'Custom fallback.');
  assert.equal(friendlyError({ code: 'P0001', message: 'FINANCIAL_CONCURRENCY_RETRY: project closure changed concurrently; reload and retry' }),
    'Another change happened at the same time. Refresh the current data and try again.');
  assert.equal(friendlyError({ code: 'P0001', message: 'FUNDING_REVIEW_REQUIRED: unresolved legacy paid contracts block new paid exposure' }),
    'Unresolved legacy paid contracts block new paid exposure');
});

console.error = originalError;

// Source-level guards (grep via fs walk to avoid shelling out).
import { readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
function walk(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}
const sources = walk('src').filter((p) => /\.(ts|tsx)$/.test(p));
const allSource = sources.map((p) => [p, read(p)]);

await ok('display sites route through the mapper', () => {
  const offenders = [];
  for (const [path, text] of allSource) {
    if (path.endsWith('lib/observability.ts')) continue;
    if (/set\w+\(\s*\(\w+ as Error\)\.message/.test(text)) offenders.push(path);
    if (/set\w+\(\s*\w+\.error\.message/.test(text)) offenders.push(path);
    if (/set\w+\(\s*(e|error|err|cause)\.message/.test(text)) offenders.push(path);
  }
  assert.deepEqual(offenders, []);
  const routed = allSource.reduce((n, [, text]) => n + (text.match(/friendlyError\(/g) || []).length, 0);
  assert.ok(routed >= 150, `expected >=150 friendlyError call sites, got ${routed}`);
});

await ok('money/destructive actions confirm via the dialog system', () => {
  const withdrawal = read('src/features/payments/WithdrawalOperationsWorkspace.tsx');
  for (const title of ['Approve manual payout?', 'Start processing this payout?', 'Record this payout as paid?', 'Mark this withdrawal as failed?', 'Record reversal of this payout?']) {
    assert.ok(withdrawal.includes(title), title);
  }
  assert.ok(withdrawal.includes('<ConfirmDialog'));
  assert.ok(withdrawal.includes('summary(w'), 'dialog shows amount/person summary');
  const marketplace = read('src/features/workforce/WorkforceMarketplace.tsx');
  assert.ok(marketplace.includes('Accept this paid assignment offer?'));
  assert.ok(marketplace.includes('Publish this recruitment?'));
  assert.equal(marketplace.includes('window.prompt'), false);
  const settings = read('src/features/organizations/OrganizationSettings.tsx');
  assert.equal(settings.includes('window.confirm'), false);
  assert.equal(settings.includes('window.prompt'), false);
  assert.ok(settings.includes('Cancel this invitation?'));
  const certs = read('src/features/workforce/ReputationCertificates.tsx');
  assert.equal(certs.includes('window.prompt'), false);
  const wizard = read('src/features/organizations/PartnerNgoApplication.tsx');
  assert.equal(wizard.includes('window.confirm'), false);
});

const savedSnapshot = {
  draft: { organization_name: 'Org', email: 'a@b.test' },
  areas: ['area-1', 'area-2'],
  programs: ['Health'],
};

await ok('wizard dirty detection covers fields, areas and programs', () => {
  assert.equal(isApplicationDraftDirty(savedSnapshot, structuredClone(savedSnapshot)), false);
  assert.equal(isApplicationDraftDirty(savedSnapshot,
    { ...savedSnapshot, areas: ['area-2', 'area-1'] }), false, 'area order does not matter');
  assert.equal(isApplicationDraftDirty(savedSnapshot,
    { ...savedSnapshot, draft: { ...savedSnapshot.draft, organization_name: 'Org 2' } }), true);
  assert.equal(isApplicationDraftDirty(savedSnapshot,
    { ...savedSnapshot, areas: ['area-1', 'area-2', 'area-3'] }), true, 'pending candidate area counts');
  assert.equal(isApplicationDraftDirty(savedSnapshot,
    { ...savedSnapshot, programs: ['Health', 'WASH'] }), true);
});

await ok('wizard submit saves first and aborts when the save fails', async () => {
  const order = [];
  const result = await submitWithSaveFirst({
    dirty: true,
    save: async () => { order.push('save'); return { id: 'app', version: 7 }; },
    submit: async (saved) => { order.push(`submit:v${saved.version}`); },
  });
  assert.equal(result, 'saved-then-submitted');
  assert.deepEqual(order, ['save', 'submit:v7'], 'submits the freshly saved version');

  const cleanOrder = [];
  assert.equal(await submitWithSaveFirst({
    dirty: false,
    save: async () => { cleanOrder.push('save'); },
    submit: async (saved) => { cleanOrder.push(`submit:${saved}`); },
  }), 'submitted');
  assert.deepEqual(cleanOrder, ['submit:null']);

  let submitted = false;
  await assert.rejects(() => submitWithSaveFirst({
    dirty: true,
    save: async () => { throw new Error('save failed'); },
    submit: async () => { submitted = true; },
  }), /save failed/);
  assert.equal(submitted, false, 'failed save aborts submit');

  const wizard = read('src/features/organizations/PartnerNgoApplication.tsx');
  assert.ok(wizard.includes('submitWithSaveFirst'));
  assert.ok(wizard.includes('Unsaved changes'));
  assert.ok(wizard.includes('Save & submit application'));
  assert.ok(wizard.includes('this is exactly what will be sent'));
});

const zeroCounts = { pending: 0, attention: 0, total: 0, waiting: 0, backoffUntil: null, drafts: 0, attendance: 0, attachments: 0 };
const label = (overrides) => deriveSyncLabel({
  online: true, syncing: false, loaded: true, error: '', counts: zeroCounts, now: 1_000_000, ...overrides,
});

await ok('sync label is truthful in every state', () => {
  assert.equal(label({}).compact, 'Synced');
  assert.equal(label({ loaded: false }).compact, 'Checking…', 'never Synced before first read');
  assert.equal(label({ error: 'boom' }).compact, 'Sync error', 'error overrides zero counts');
  assert.equal(label({ counts: { ...zeroCounts, attention: 2, total: 2 } }).badge, 'Attention');
  assert.equal(label({ online: false, counts: { ...zeroCounts, pending: 1, total: 1, drafts: 1 } }).full, 'Offline · 2 on device');
  assert.equal(label({ syncing: true, counts: { ...zeroCounts, pending: 1, total: 1 } }).compact, 'Syncing…');
  assert.equal(label({ counts: { ...zeroCounts, pending: 3, total: 3 } }).compact, 'Pending · 3');
  const backoff = label({ counts: { ...zeroCounts, pending: 1, total: 1, waiting: 1, backoffUntil: 1_300_000 } });
  assert.equal(backoff.badge, 'Retry pending');
  assert.match(backoff.full, /waiting to retry · next attempt/);
  const drafts = label({ counts: { ...zeroCounts, drafts: 2 } });
  assert.notEqual(drafts.compact, 'Synced', 'unsynced drafts block the Synced claim');
  assert.match(drafts.full, /2 drafts still on device/);
  assert.match(label({ counts: { ...zeroCounts, attachments: 1 } }).full, /1 attachment still on device/);
  assert.match(label({ counts: { ...zeroCounts, attendance: 1 } }).full, /1 attendance copy still on device/);

  const status = read('src/features/surveys/SurveySyncStatus.tsx');
  assert.ok(status.includes('deriveSyncLabel'));
  assert.ok(status.includes('deviceInventory'), 'label accounts for drafts/attendance/attachments');
  assert.ok(status.includes('useState<SurveyQueueSummary|null>(null)'), 'no fake zero summary before first read');
});

console.log(`\n${passed} uiux quick-wins checks passed`);
