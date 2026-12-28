// Fix-now package (migration 00880 + frontend): consent-ledger hardening
// (created_at/detail cannot be caller-supplied, no bare admin forge,
// organization-scoped retention, append-order latest), org-document delete
// by non-uploader with audit, MFA fail-closed, offline store reset,
// crash guards, Suspense below topbar.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {schemaDb} from './schema-test-db.mjs';
import {currentConsentStates} from '../src/lib/consentLedger.ts';
import {isStepUpBlocking} from '../src/lib/mfaStepUp.ts';
import {readFundingRequest} from '../src/features/finance/fundingRequest.ts';

let passed=0;
const ok=async(name,fn)=>{await fn();passed+=1;console.log(`PASS ${name}`);};

await ok('frontend: check-failed blocks, append order wins, corrupt funding retained',async()=>{
  assert.equal(isStepUpBlocking({decision:'check-failed',message:'x'}),true);
  assert.equal(isStepUpBlocking({decision:'allow-unavailable',message:'x'}),false);
  const states=currentConsentStates([
    {id:1,purpose:'gps_attendance',event_type:'granted',consent_version:'v1',created_at:'2999-01-01T00:00:00Z'},
    {id:2,purpose:'gps_attendance',event_type:'withdrawn',consent_version:'v1',created_at:'2020-01-01T00:00:00Z'},
  ]);
  assert.equal(states.find(s=>s.purpose==='gps_attendance').status,'withdrawn',
    'future-dated grant must not defeat a later withdrawal');
  const store=new Map();
  globalThis.sessionStorage={getItem:k=>store.get(k)??null,setItem:(k,v)=>store.set(k,v),removeItem:k=>store.delete(k)};
  store.set('fieldlance:funding-request:u1','{corrupt');
  assert.throws(()=>readFundingRequest('u1'),/needs review/);
  store.set('fieldlance:funding-request:u1','null');
  assert.throws(()=>readFundingRequest('u1'),/needs review/);
  assert.equal(readFundingRequest('nobody'),null);
});

await ok('frontend: fail-closed catch, offline reset, suspense below topbar',async()=>{
  const shell=readFileSync('src/app/AppShell.tsx','utf8');
  assert.match(shell,/isMfaUnavailableError\(error as/);
  assert.match(shell,/decision: "check-failed"/);
  assert.match(shell,/Retry two-factor check/);
  assert.doesNotMatch(shell,/step-up is not being enforced for this view/);
  assert.ok(shell.indexOf('workspace-topbar')<shell.indexOf('Loading workspace'),
    'topbar renders outside the route Suspense boundary');
  assert.match(shell,/account\.email \|\| "F"/);
  const store=readFileSync('src/features/surveys/offlineSurveyStore.ts','utf8');
  assert.match(store,/open\.onerror = \(\) => \{ database = null;/);
  const settings=readFileSync('src/features/organizations/OrganizationSettings.tsx','utf8');
  assert.match(settings,/Pending identity change request could not be loaded/);
});

const db=await schemaDb();
const ids=Object.fromEntries(['admin','user','other','uploader','orgadmin2'].map((n,i)=>
  [n,`b8800000-0000-4000-8000-${String(i+1).padStart(12,'0')}`]));
const rows=async(q,p=[])=>(await db.query(q,p)).rows;
const one=async(q,p=[])=>(await rows(q,p))[0];
async function as(name){await db.exec('RESET ROLE');
  await db.query("select set_config('request.jwt.claim.sub',$1,false)",[name?ids[name]:'']);
  await db.exec(`SET ROLE ${name?'authenticated':'anon'}`);}
async function root(){await db.exec('RESET ROLE');
  await db.query("select set_config('request.jwt.claim.sub','',false)");}
async function call(name,args=[]){
  return (await rows(`select public.${name}(${args.map((_,i)=>'$'+(i+1)).join(',')}) result`,args))[0].result;}
const insertConsent=(extra='',vals='')=>db.query(
  `insert into public.consent_ledger(subject_type,subject_id,organization_id,purpose,event_type,consent_version,capture_channel,actor_id${extra})
   values($1,$2,$3,$4,$5,'v1','web',$6${vals})`,
  insertConsent.args);

for(const [name,id] of Object.entries(ids))
  await db.query('insert into auth.users(id,email,raw_user_meta_data) values($1,$2,$3::jsonb)',
    [id,`${name}@example.test`,JSON.stringify({full_name:name})]);
await db.query("update public.accounts set platform_role='admin' where id=$1",[ids.admin]);

await ok('consent: direct insert cannot supply created_at or detail',async()=>{
  await as('user');
  insertConsent.args=['account',ids.user,null,'gps_attendance','granted',ids.user];
  await insertConsent(); // legitimate self-service still works
  await assert.rejects(()=>db.query(
    `insert into public.consent_ledger(subject_type,subject_id,purpose,event_type,consent_version,capture_channel,actor_id,created_at)
     values('account',$1,'gps_attendance','granted','v1','web',$1,'2999-01-01')`,[ids.user]),/permission denied/i);
  await assert.rejects(()=>db.query(
    `insert into public.consent_ledger(subject_type,subject_id,purpose,event_type,consent_version,capture_channel,actor_id,created_at)
     values('account',$1,'gps_attendance','withdrawn','v1','web',$1,'2000-01-01')`,[ids.user]),/permission denied/i);
  await assert.rejects(()=>db.query(
    `insert into public.consent_ledger(subject_type,subject_id,purpose,event_type,consent_version,capture_channel,actor_id,detail)
     values('account',$1,'gps_attendance','granted','v1','web',$1,'{"x":1}')`,[ids.user]),/permission denied/i);
  const row=await one('select created_at from public.consent_ledger where subject_id=$1',[ids.user]);
  assert.ok(new Date(row.created_at).getTime()<=Date.now()+60000,'created_at server-pinned');
});

await ok('consent: no admin forge, no org pollution, detail bounded for all writers',async()=>{
  await as('admin');
  // Bare is_admin() branch removed: beneficiary + other-account forgery refused.
  insertConsent.args=['beneficiary',ids.other,null,'survey_participation','withdrawn',ids.admin];
  await assert.rejects(()=>insertConsent(),/row-level security/i);
  insertConsent.args=['account',ids.other,null,'gps_attendance','withdrawn',ids.admin];
  await assert.rejects(()=>insertConsent(),/row-level security/i);
  // Admin self-consent still works.
  insertConsent.args=['account',ids.admin,null,'communications','granted',ids.admin];
  await insertConsent();
  await root();
  const org=await one("insert into public.organizations(name,registration_number,status) values('Fix Now Org','FN-2026-01','active') returning id");
  await as('user');
  insertConsent.args=['account',ids.user,org.id,'communications','granted',ids.user];
  await assert.rejects(()=>insertConsent(),/row-level security/i,'account-self cannot tag an organization');
  await root();
  await assert.rejects(()=>db.query(
    `insert into public.consent_ledger(subject_type,subject_id,purpose,event_type,consent_version,capture_channel,actor_id,detail)
     values('account',$1,'communications','granted','v1','web',$1,$2::jsonb)`,
    [ids.user,JSON.stringify({blob:'x'.repeat(5000)})]),/consent_ledger_detail_bound/);
  await assert.rejects(()=>db.query(
    `insert into public.consent_ledger(subject_type,subject_id,organization_id,purpose,event_type,consent_version,capture_channel,actor_id)
     values('organization',$1,$2,'communications','granted','v1','admin_recorded',$3)`,
    [org.id,ids.other,ids.admin]),/consent_ledger_org_coherence/);
});

await ok('consent: retention grouping is organization-scoped',async()=>{
  await root();
  const orgA=await one("insert into public.organizations(name,registration_number,status) values('Retention Org A','FN-2026-02','active') returning id");
  const orgB=await one("insert into public.organizations(name,registration_number,status) values('Retention Org B','FN-2026-03','active') returning id");
  const subject='b8800000-0000-4000-8000-000000000099';
  // Org A: granted then withdrawn >1yr ago (eligible). Org B: granted only.
  for(const [org,event,when] of [[orgA.id,'granted','2024-01-01'],[orgA.id,'withdrawn','2024-06-01'],[orgB.id,'granted','2024-01-01']])
    await db.query(
      `insert into public.consent_ledger(subject_type,subject_id,organization_id,purpose,event_type,consent_version,capture_channel,actor_id,created_at)
       values('beneficiary',$1,$2,'survey_participation',$3,'v1','admin_recorded',$4,$5)`,
      [subject,org,event,ids.admin,when]);
  const preview=await one("select app_private.retention_enforce(true,100,'2026-12-28T00:00:00Z') result");
  assert.equal(preview.result.consent_records,2,'only org A history eligible, org B untouched');
});

await ok('org doc: non-uploader completes delete, audited, idempotent begin',async()=>{
  await root();
  const org=await one("select id from public.organizations where registration_number='FN-2026-01'");
  await db.query("insert into public.organization_memberships(organization_id,user_id,role,status) values($1,$2,'ngo_admin','active'),($1,$3,'ngo_admin','active')",
    [org.id,ids.uploader,ids.orgadmin2]);
  const doc=await one(
    `insert into public.organization_compliance_documents(organization_id,uploaded_by,file_name,mime_type,byte_size,object_path,state,review_status)
     values($1,$2,'proof.pdf','application/pdf',10,'org/fix-now/proof.pdf','ready','accepted') returning id`,
    [org.id,ids.uploader]);
  await db.query("insert into storage.objects(bucket_id,name,metadata) values('fieldlance-org-compliance','org/fix-now/proof.pdf','{}')");
  // Outsider cannot begin.
  await as('other');
  await assert.rejects(()=>call('begin_organization_document_delete',[doc.id]),/not found/i);
  // Non-uploader org admin begins; second begin idempotent (no version bump).
  await as('orgadmin2');
  const path=await call('begin_organization_document_delete',[doc.id]);
  assert.equal(path,'org/fix-now/proof.pdf');
  const v1=(await one('select version,state from public.organization_compliance_documents where id=$1',[doc.id]));
  assert.equal(v1.state,'deleting');
  await call('begin_organization_document_delete',[doc.id]);
  const v2=(await one('select version from public.organization_compliance_documents where id=$1',[doc.id]));
  assert.equal(v2.version,v1.version,'double-begin does not bump version');
  // Storage delete as the non-uploader (RLS policy path, not root).
  await db.query("delete from storage.objects where bucket_id='fieldlance-org-compliance' and name=$1",[path]);
  await root();
  assert.equal((await rows("select 1 from storage.objects where bucket_id='fieldlance-org-compliance' and name=$1",[path])).length,0,
    'non-uploader storage delete allowed while deleting');
  await as('orgadmin2');
  await call('finish_organization_document_delete',[doc.id]);
  const done=await one('select state from public.organization_compliance_documents where id=$1',[doc.id]);
  assert.equal(done.state,'deleted');
  await root();
  const audit=await rows("select action from public.audit_events where organization_id=$1 and action like 'organization_document_delete%' order by created_at",[org.id]);
  assert.deepEqual(audit.map(a=>a.action),
    ['organization_document_delete_started','organization_document_deleted']);
});

console.log(`\n${passed} fix-now package scenarios passed.`);
await db.close();
