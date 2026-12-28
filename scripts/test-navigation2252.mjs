import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {getMobileNavigation,getNavigationGroups,organizationPageLabel,readAccountActionsExpanded,readSidebarCollapsed,saveAccountActionsExpanded,saveSidebarCollapsed,staffPageLabel,workspacePageLabel} from '../src/app/navigation.ts';
let passed=0;
const ok=async(name,fn)=>{await fn();passed++;console.log('PASS '+name)};
await ok('every workspace groups authorized pages exactly once without adding permissions',()=>{
 const allowed=['Overview','Notifications','Task Center','My profile','Work experience','Private documents','Project team','Project funding','Unknown future page'];
 for(const kind of ['personal','organization','staff','project','onboarding','access']){
  const groups=getNavigationGroups(kind,allowed);const pages=groups.flatMap(g=>g.pages);
  assert.deepEqual([...pages].sort(),[...allowed].sort());assert.equal(new Set(pages).size,pages.length);assert.equal(new Set(groups.map(g=>g.label)).size,groups.length);
  assert(groups.every(g=>g.pages.length>0));assert.deepEqual(getNavigationGroups(kind,[]),[]);
 }
});
await ok('worker Updates and Tasks belong to Overview and verification belongs to Profile',()=>{
 const groups=getNavigationGroups('personal',['Overview','Task Center','Notifications','Verification','My profile','Private documents','Work experience']);
 assert.deepEqual(groups.find(g=>g.label==='Overview').pages,['Overview','Task Center','Notifications']);
 assert.deepEqual(groups.find(g=>g.label==='Profile').pages,['My profile','Verification','Private documents']);
 assert.deepEqual(groups.find(g=>g.label==='Career').pages,['Work experience']);
});
await ok('organization and staff finance and optional impact modules stay distinct',()=>{
 for(const kind of ['organization','staff']){
  const groups=getNavigationGroups(kind,['Project funding','Beneficiary cases','Assistance ledger','Data sharing']);
  assert.deepEqual(groups.find(g=>g.label==='Finance').pages,['Project funding']);
  assert.deepEqual(groups.find(g=>g.label==='Impact operations').pages,['Beneficiary cases','Assistance ledger','Data sharing']);
 }
});
await ok('onboarding exposes only application and updates supplied by resolver',()=>{
 assert.deepEqual(getNavigationGroups('onboarding',['Partner NGO application','Notifications']),[{label:'Organization',pages:['Partner NGO application','Notifications']}]);
});
await ok('sidebar preference persists and unavailable storage is safe',()=>{
 const data=new Map();globalThis.localStorage={getItem:k=>data.get(k),setItem:(k,v)=>data.set(k,v)};
 assert.equal(readSidebarCollapsed(),false);saveSidebarCollapsed(true);assert.equal(readSidebarCollapsed(),true);saveSidebarCollapsed(false);assert.equal(readSidebarCollapsed(),false);
 globalThis.localStorage={getItem:()=>{throw Error('blocked')},setItem:()=>{throw Error('blocked')}};
 assert.equal(readSidebarCollapsed(),false);saveSidebarCollapsed(true);delete globalThis.localStorage;
});
await ok('public labels preserve internal page identifiers',()=>{
 assert.equal(workspacePageLabel('Partner NGOs',true),'Organizations');assert.equal(workspacePageLabel('Partner NGO application',false),'Organization application');assert.equal(workspacePageLabel('Activity',true),'Account activity');
});
await ok('rendered navigation has accessible names active indication and notification count',async()=>{
 const {createServer}=await import('vite');const React=await import('react');const {renderToStaticMarkup}=await import('react-dom/server');
 const server=await createServer({optimizeDeps:{noDiscovery:true,include:[]},server:{middlewareMode:true},appType:'custom'});
 try{
  const {SidebarNavigation}=await server.ssrLoadModule('/src/components/layout/SidebarNavigation.tsx');
  const html=renderToStaticMarkup(React.createElement(SidebarNavigation,{groups:getNavigationGroups('personal',['Overview','Notifications']),items:[['Overview',()=>null],['Notifications',()=>null]],page:'Notifications',label:p=>workspacePageLabel(p,true),unread:5,onNavigate:()=>{}}));
  assert.match(html,/aria-label="Main navigation"/);assert.match(html,/aria-label="Updates, 5 unread"/);assert.match(html,/aria-current="page"/);assert.match(html,/title="Updates"/);assert.match(html,/aria-controls="sidebar-group-0"/);
 }finally{await server.close()}
});
await ok('account menu aria-controls never dangles and panel toggles name their panels',async()=>{
 const {createServer}=await import('vite');const React=await import('react');const {renderToStaticMarkup}=await import('react-dom/server');
 const server=await createServer({optimizeDeps:{noDiscovery:true,include:[]},server:{middlewareMode:true},appType:'custom'});
 const props={name:'Test User',detail:'test@example.com',initial:'T',securityOpen:true,privacyOpen:false,onSecurity:()=>{},onPrivacy:()=>{},onSignOut:()=>{},onSignOutOtherDevices:()=>{},onSignOutAllDevices:()=>{}};
 try{
  const {AccountActionsMenu}=await server.ssrLoadModule('/src/components/layout/SidebarNavigation.tsx');
  globalThis.localStorage={getItem:()=>null,setItem:()=>{}};
  const closed=renderToStaticMarkup(React.createElement(AccountActionsMenu,props));
  assert.match(closed,/aria-expanded="false"/);assert.doesNotMatch(closed,/aria-controls=/);assert.doesNotMatch(closed,/account-actions-panel/);
  globalThis.localStorage={getItem:k=>k==='fieldlance-account-actions-expanded'?'true':null,setItem:()=>{}};
  const open=renderToStaticMarkup(React.createElement(AccountActionsMenu,props));
  assert.match(open,/aria-controls="account-actions-panel"/);assert.match(open,/id="account-actions-panel"/);
  assert.match(open,/aria-expanded="true" aria-controls="account-security-panel"/);
  assert.doesNotMatch(open,/aria-controls="account-privacy-panel"/);
  const shell=readFileSync('src/app/AppShell.tsx','utf8');
  assert.match(shell,/id=\{SECURITY_PANEL_ID\}/);assert.match(shell,/id=\{PRIVACY_PANEL_ID\}/);
 }finally{delete globalThis.localStorage;await server.close()}
});
await ok('production sandbox rendering and import are dev-gated; unavailable channels are not shown',()=>{
 const shell=readFileSync('src/app/AppShell.tsx','utf8'),notifications=readFileSync('src/features/notifications/Notifications.tsx','utf8'),capabilityContract=readFileSync('src/app/capabilityContract.ts','utf8');
 assert.match(shell,/const MockEWalletSandbox = import\.meta\.env\.DEV \? lazy/);assert.match(shell,/dev: import\.meta\.env\.DEV/);assert.match(capabilityContract,/if \(input\.dev\) pages\.push\('E-Wallet sandbox'\)/);assert.match(shell,/page === "E-Wallet sandbox" && import\.meta\.env\.DEV/);
 assert.doesNotMatch(notifications,/<strong>Email alerts<\/strong>|<strong>Push alerts<\/strong>/);
 assert.match(notifications,/p_email: preferences.email_enabled/);assert.match(notifications,/p_push: preferences.push_enabled/);
});
await ok('typed navigation refactor preserves labels, mobile tabs and preference keys',()=>{
 // Global renames apply to every workspacePageLabel caller.
 assert.equal(workspacePageLabel('Volunteers',false),'Field Workers');
 assert.equal(workspacePageLabel('Partner NGOs',false),'Organizations');
 // Personal-only rename; non-personal Activity stays literal.
 assert.equal(workspacePageLabel('Activity',true),'Account activity');
 assert.equal(workspacePageLabel('Activity',false),'Activity');
 // Shared management labels reach organization and staff alike.
 assert.equal(organizationPageLabel('Beneficiary cases'),'Cases');
 assert.equal(organizationPageLabel('Assistance ledger'),'Assistance');
 assert.equal(staffPageLabel('Beneficiary cases'),'Cases');
 assert.equal(organizationPageLabel('Overview'),'Home');
 assert.equal(staffPageLabel('Overview'),'Operations home');
 // Unknown and prototype-colliding names fall back to themselves, never to
 // inherited Object.prototype members.
 for(const name of ['Unknown future page','toString','constructor','hasOwnProperty','__proto__']){
  assert.equal(workspacePageLabel(name,true),name);
  assert.equal(workspacePageLabel(name,false),name);
  assert.equal(organizationPageLabel(name),name);
  assert.equal(staffPageLabel(name),name);
 }
 // Mobile tabs are a subset of authorized destinations only.
 assert.deepEqual(getMobileNavigation('personal',['Overview','My profile']).map(i=>i.target),['Overview','My profile']);
 assert.deepEqual(getMobileNavigation('project',['Overview']),[]);
 // Preference keys unchanged from the pre-refactor format.
 const data=new Map();globalThis.localStorage={getItem:k=>data.get(k)??null,setItem:(k,v)=>data.set(k,v)};
 saveSidebarCollapsed(true);saveAccountActionsExpanded(true);
 assert.deepEqual([...data.keys()].sort(),['fieldlance-account-actions-expanded','fieldlance-sidebar-collapsed']);
 assert.equal(readSidebarCollapsed(),true);assert.equal(readAccountActionsExpanded(),true);
 delete globalThis.localStorage;
});
console.log(`\n${passed} navigation stabilization scenarios passed.`);
