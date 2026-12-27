import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { getAuthorizedNavigationPages, getCapabilityContract } from '../src/app/capabilityContract.ts';
import { getNavigationGroups } from '../src/app/navigation.ts';

const read = (path) => readFileSync(path, 'utf8');
const pkg = JSON.parse(read('package.json'));
const shell = read('src/app/AppShell.tsx');
const navigation = read('src/app/navigation.ts');
const css = read('src/styles/fieldlance-2420.css');
let passed = 0;
function ok(name, fn) { fn(); passed += 1; console.log(`PASS ${name}`); }

function caps(platformRole) {
  return getCapabilityContract({
    platformRole, staffWorkspace: true, organizationWorkspace: false,
    projectWorkspace: false, projectRole: null, ownsWorkspaceProject: false,
  });
}

ok('sidebar minimal-fix test is registered', () => {
  assert.equal(pkg.scripts['test:sidebar-minimal-fix'],
    'node --experimental-strip-types scripts/test-sidebar-minimal-fix.mjs');
  assert.ok(pkg.scripts.test.includes('test:sidebar-minimal-fix'));
});

ok('dead legacy navigationGroups export is gone', () => {
  assert.ok(!/export const navigationGroups/.test(navigation));
  assert.ok(!shell.includes('navigationGroups'));
});

ok('every authorized page is grouped (no Other tools) for all workspace kinds', () => {
  const cases = [
    ['personal', caps('volunteer')],
    ['organization', caps('ngo_admin')],
    ['onboarding', caps('volunteer')],
    ['access', caps('volunteer')],
    ['staff', caps('super_admin')],
    ['staff', caps('auditor')],
    ['staff', caps('volunteer_manager')],
    ['staff', caps('ngo_manager')],
    ['staff', caps('survey_manager')],
    ['staff', caps('admin')],
  ];
  for (const [kind, capabilities] of cases) {
    const pages = getAuthorizedNavigationPages({ kind, capabilities, dev: true });
    const groups = getNavigationGroups(kind, pages);
    assert.ok(!groups.some((g) => g.label === 'Other tools'), `${kind} has ungrouped pages`);
    assert.deepEqual(groups.flatMap((g) => g.pages).sort(), [...pages].sort(), kind);
  }
  for (const projectRole of ['project_manager', 'area_focal_person', undefined]) {
    const pages = getAuthorizedNavigationPages({ kind: 'project', capabilities: caps('volunteer'), projectRole });
    const groups = getNavigationGroups('project', pages);
    assert.ok(!groups.some((g) => g.label === 'Other tools'), `project ${projectRole}`);
  }
});

ok('auditor visibility unchanged (intent unconfirmed, documented current state)', () => {
  const pages = getAuthorizedNavigationPages({ kind: 'staff', capabilities: caps('auditor') });
  for (const page of ['Partner NGOs', 'Survey projects', 'Verification', 'Reports & Analytics', 'Notifications', 'Activity']) {
    assert.ok(pages.includes(page), `auditor sees ${page}`);
  }
  for (const page of ['Accounts', 'Memberships', 'Withdrawal operations', 'Geography', 'NGO applications']) {
    assert.ok(!pages.includes(page), `auditor does not see ${page}`);
  }
});

ok('Access status stays the access-workspace panel item (documented pseudo-page)', () => {
  // Audit F-5: item re-shows the access panel; removing it would leave the
  // access workspace with Notifications only. Kept intentionally.
  assert.deepEqual(getAuthorizedNavigationPages({ kind: 'access', capabilities: caps('volunteer') }),
    ['Access status', 'Notifications']);
  assert.ok(shell.includes('No operational workspace is currently available'));
});

ok('account actions regrouped with distinct icons', () => {
  const footer = shell.slice(shell.indexOf('className="sidebar-footer"'), shell.indexOf('</aside>'));
  const order = ['Security (MFA)', 'Privacy &amp; consent', 'account-divider', '>Sign out<',
    'Sign out other devices', 'Sign out all devices'];
  let at = -1;
  for (const marker of order) {
    const next = footer.indexOf(marker);
    assert.ok(next > at, `${marker} in order`);
    at = next;
  }
  assert.ok(footer.includes('<KeyRound size={17} />'), 'MFA uses KeyRound');
  assert.ok(footer.includes('<Lock size={17} />'), 'Privacy uses Lock');
  assert.ok(footer.includes('<MonitorSmartphone size={15} />'), 'other devices uses MonitorSmartphone');
  assert.ok(!footer.includes('ShieldCheck'), 'no ShieldCheck in account actions');
  assert.ok(footer.includes('logout-secondary logout-danger'), 'all-devices is secondary/danger');
  assert.ok(footer.includes('role="group" aria-label="Account"'));
});

ok('identity and sign out pinned in sticky footer; trust card not on staff', () => {
  assert.ok(shell.includes('className="sidebar-footer"'));
  assert.ok(css.includes('.sidebar-footer{position:sticky;bottom:0'));
  assert.ok(shell.includes('{!poem && <div className="trust">'));
});

ok('single workspace renders static label, dropdown only with 2+', () => {
  assert.ok(shell.includes("access.workspaces.length + (scope === 'access' ? 1 : 0) <= 1"));
  assert.ok(shell.includes('className="workspace-static"'));
  assert.ok(css.includes('.sidebar .workspace-static'));
  // identity no longer duplicates the workspace label
  assert.ok(shell.includes('{account.email || currentWorkspaceLabel}'));
});

ok('nav touch target 44px on coarse pointers', () => {
  assert.ok(/@media\(pointer:coarse\)\{\s*\.sidebar nav \.nav-item\{min-height:44px\}/.test(css));
});

ok('nav icon monotony reduced', () => {
  const iconFn = shell.slice(shell.indexOf('function navigationIcon'), shell.indexOf('function mobileNavigationIcon'));
  assert.ok((iconFn.match(/return Users;/g) || []).length === 1, 'Users used once');
  assert.ok(!iconFn.includes('return ShieldCheck'), 'ShieldCheck no longer a nav icon');
});

console.log(`\n${passed} sidebar minimal-fix scenarios passed`);
