import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let passed = 0;
async function ok(name, fn) {
  await fn();
  passed += 1;
  console.log(`PASS ${name}`);
}

const auth = readFileSync('src/features/auth/Auth.tsx', 'utf8');
const css = readFileSync('src/features/auth/Auth.module.css', 'utf8'); // CSS Phase 3: auth rules moved to feature module
const tokens = readFileSync('src/styles/tokens.css', 'utf8');

await ok('auth keeps one login and two public signup choices', async () => {
  assert.match(auth, /Field Worker/);
  assert.match(auth, /Organization/);
  assert.doesNotMatch(auth, /label: "FieldLance Staff"/);
  assert.match(auth, /Choose FieldLance workspace/i);
  assert.match(auth, /Sign in to FieldLance/i);
});

await ok('auth uses role-specific operational storytelling without changing account semantics', async () => {
  assert.match(auth, /Find field work\. Build experience\. Earn\./i);
  assert.match(auth, /Build reliable field teams\./i);
  assert.match(auth, /Sign in to access your authorized workspaces/);
  assert.match(auth, /Create your FieldLance account/i);
});

await ok('authentication controls are concise and accessible', async () => {
  assert.match(auth, /Create account/);
  assert.match(auth, /: \"Sign in\"/);
  assert.match(auth, /Forgot password\?/);
  assert.match(auth, /passwordToggle/);
  assert.match(auth, /EyeOff/);
  assert.match(auth, /role="tablist"/);
  assert.match(auth, /aria-selected/);
  assert.doesNotMatch(auth, /POEM \{APP_VERSION\}/);
});

await ok('premium auth styling uses a 43 57 split enterprise primary and white fields', async () => {
  assert.match(css, /43%\) minmax\(0,57%\)/);
  assert.match(tokens, /--fieldlance-blue: #0a78d8/i);
    assert.match(tokens, /--fieldlance-emerald: #00b96f/i);
    assert.match(tokens, /--fieldlance-navy: #071a32/i);
  assert.match(css, /\.authShellPremium input\{[^}]*background:#fff/);
  assert.match(css, /authAccountNote/);
  assert.match(css, /authPrimaryAction/);
});

await ok('mobile auth keeps compact brand context instead of squeezing desktop split view', async () => {
  assert.match(css, /@media\(max-width:800px\)/);
  assert.match(css, /\.authShellPremium\{display:block/);
  assert.match(css, /\.authStoryMain h1[^}]*display:none/);
});

console.log(`\n${passed} FieldLance 2.13.2 authentication experience scenarios passed.`);
