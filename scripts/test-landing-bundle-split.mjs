// Landing bundle split (UI/UX audit HIGH 5): landing/auth routes must not
// download the authenticated app shell, workspaces, or the offline
// store/EXIF/TUS/quarantine chain before a session exists.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = p => readFileSync(p, 'utf8');
const app = read('src/app/App.tsx');
const shell = read('src/app/AppShell.tsx');
const auth = read('src/features/auth/Auth.tsx');
const owner = read('src/features/surveys/fieldOwner.ts');
const store = read('src/features/surveys/offlineSurveyStore.ts');
const html = read('index.html');
let passed = 0;
const ok = (name, fn) => { fn(); passed++; console.log('PASS ' + name); };

ok('app shell and certificate verification are lazy behind the session/route boundary', () => {
  assert.match(app, /const Workspace=lazy\(\(\)=>import\("\.\/AppShell"\)/);
  assert.match(app, /const CertificateVerification=lazy\(\(\)=>import\("\.\.\/features\/workforce\/ReputationCertificates"\)/);
  assert.doesNotMatch(app, /import \{ Workspace \} from "\.\/AppShell"/);
  assert.doesNotMatch(app, /import \{CertificateVerification\} from/);
});

ok('landing/auth entry does not eagerly import the offline store chain', () => {
  for (const src of [app, auth]) {
    assert.doesNotMatch(src, /from ['"][^'"]*offlineSurveyStore['"]/);
    assert.doesNotMatch(src, /from ['"][^'"]*(fieldAttachments|tusUpload|exifStrip|documentQuarantine)['"]/);
    assert.match(src, /from ['"][^'"]*surveys\/fieldOwner['"]|from ['"]\.\.\/surveys\/fieldOwner['"]/);
  }
  // fieldOwner is dependency-free localStorage marker code only.
  assert.doesNotMatch(owner, /^import /m);
  assert.match(owner, /poem-field-owner/);
  assert.match(owner, /poem-field-locked/);
  // Store re-exports the marker so existing store consumers keep working.
  assert.match(store, /export \{offlineOwner,rememberFieldOwner,lockFieldDevice\} from "\.\/fieldOwner";/);
});

ok('review queue, sync status, geography, task center, org settings are lazy in the shell', () => {
  for (const mod of [
    '../features/surveys/SurveyReviewQueue',
    '../features/surveys/SurveySyncStatus',
    '../features/geography/GeographyManager',
    '../features/operations/TaskCenter',
    '../features/organizations/OrganizationSettings',
  ]) {
    assert.match(shell, new RegExp(`lazy\\(\\(\\)=>import\\("${mod.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\)`));
    assert.doesNotMatch(shell, new RegExp(`^import \\{[^\\n]+\\} from "${mod.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`, 'm'));
  }
  // Sign-out device inventory loads on demand, not with the shell chunk.
  assert.doesNotMatch(shell, /^import \{deviceInventory\}/m);
  assert.match(shell, /await import\("\.\.\/features\/surveys\/fieldDeviceLifecycle"\)/);
});

ok('loading fallbacks exist and never claim synced/open before load', () => {
  assert.match(app, /Opening FieldLance workspace…/);
  assert.match(shell, /Checking sync…/);
  assert.match(html, /role="status"[^>]*>Opening FieldLance…/);
});

console.log(`${passed} landing bundle split checks passed`);
