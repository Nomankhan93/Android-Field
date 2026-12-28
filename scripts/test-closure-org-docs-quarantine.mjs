// Closure unification + organization document quarantine (migration 00870).
// Closure: legacy close_survey_project delegates to the canonical closure
// state machine (state/version/event/audit), double-close idempotent,
// unauthorized refused, later-stage blockers still refuse.
// Org docs: application + compliance documents quarantine on finish,
// download/review/approval blocked until reviewer (never uploader) release
// with reason or service-role scan pass; legacy docs labelled, downloadable.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {schemaDb} from './schema-test-db.mjs';

let passed=0;
const ok=async(name,fn)=>{await fn();passed+=1;console.log(`PASS ${name}`);};
const db=await schemaDb();
const ids=Object.fromEntries(['super','manager','applicant','orgadmin','worker'].map((n,i)=>[n,`b8700000-0000-4000-8000-${String(i+1).padStart(12,'0')}`]));
const rows=async(q,p=[])=>(await db.query(q,p)).rows;
const one=async(q,p=[])=>(await rows(q,p))[0];
async function as(name){await db.exec('RESET ROLE');await db.query("select set_config('request.jwt.claim.sub',$1,false)",[name?ids[name]:'']);await db.exec(`SET ROLE ${name?'authenticated':'anon'}`)}
async function root(){await db.exec('RESET ROLE');await db.query("select set_config('request.jwt.claim.sub','',false)");}
async function call(name,args=[]){return (await rows(`select public.${name}(${args.map((_,i)=>'$'+(i+1)).join(',')}) result`,args))[0].result}
const HASH='a'.repeat(64);

for(const [name,id] of Object.entries(ids))await db.query('insert into auth.users(id,email,raw_user_meta_data) values($1,$2,$3::jsonb)',[id,`${name}@example.test`,JSON.stringify({full_name:name})]);
await db.query("update public.accounts set platform_role='super_admin' where id=$1",[ids.super]);
await db.query("update public.accounts set platform_role='ngo_manager' where id=$1",[ids.manager]);
await as('super');
const sindh=await call('save_geography',[null,null,'province','Sindh','T870-SND','Fixture',true]);
const org=await call('save_organization',[null,{name:'Closure Quarantine Org',registration_number:'CQO-2026-01',status:'active'}]);
await call('set_membership',[org,ids.orgadmin,'ngo_admin','active']);
// Operating area so project creation passes 00860 enforcement.
await root();
await db.query('insert into public.organization_areas(organization_id,geography_id) values($1,$2) on conflict do nothing',[org,sindh]);
await as('super');
const template=await call('publish_survey_template',['Closure Template',[{id:'q',label:'Question',type:'text',required:true}]]);
const dates=await one("select ((now() at time zone 'UTC')::date-1)::text start,((now() at time zone 'UTC')::date+60)::text finish");
const project=await call('create_survey_project',[org,'Closure Project',template,sindh,20,dates.start,dates.finish,'Closure purpose text','v1','Explain and obtain consent.']);

await ok('legacy close delegates to canonical closure state machine',async()=>{
  await as('worker');
  await assert.rejects(()=>call('close_survey_project',[project]),/permission/i);
  await as('super');
  const before=await one('select status,project_closure_state,closure_version from public.survey_projects where id=$1',[project]);
  await call('close_survey_project',[project]);
  const after=await one('select status,project_closure_state,closure_version,collection_closed_at from public.survey_projects where id=$1',[project]);
  assert.equal(after.status,'closed');
  assert.equal(after.project_closure_state,'collection_closed');
  assert.equal(after.closure_version,before.closure_version+1);
  assert.ok(after.collection_closed_at);
  const events=await rows("select * from public.project_closure_events where project_id=$1 and event_type='advanced'",[project]);
  assert.equal(events.length,1);
  assert.equal(events[0].to_state,'collection_closed');
  const audit=await rows("select * from public.audit_events where action='project_closure_advanced' and organization_id=$1",[org]);
  assert.equal(audit.length,1);
  // Double-close is idempotent: no version bump, no second event.
  await call('close_survey_project',[project]);
  const again=await one('select closure_version from public.survey_projects where id=$1',[project]);
  assert.equal(again.closure_version,after.closure_version);
  assert.equal((await rows("select * from public.project_closure_events where project_id=$1",[project])).length,1);
});

await ok('later closure stages still refuse with blockers',async()=>{
  await root();
  // Unresolved submitted response blocks operational completion.
  const house=await one("insert into public.registry_households(project_id,label,geography_id,created_by) values($1,'Blocker household',$2,$3) returning id",[project,sindh,ids.super]);
  const person=await one("insert into public.registry_persons(project_id,household_id,full_name,created_by) values($1,$2,'Blocker Person',$3) returning id",[project,house.id,ids.super]);
  await db.query("insert into public.survey_responses(project_id,person_id,collector_id,answers,consent,status) values($1,$2,$3,'{}','{}','submitted')",[project,person.id,ids.worker]);
  await as('super');
  const p=await one('select closure_version from public.survey_projects where id=$1',[project]);
  await assert.rejects(()=>call('advance_project_closure',[project,'operational_completed','Trying to complete operations',p.closure_version]),/UNRESOLVED_OPERATIONAL_OBLIGATIONS/);
  const status=await call('project_closure_status',[project]);
  assert.equal(status.state,'collection_closed');
  assert.ok(status.blockers.length>0);
});

// --- Application documents ---
let app,appDoc;
await ok('application document quarantines; download/review/approval blocked',async()=>{
  await as('applicant');
  app=await call('save_partner_ngo_application',[null,{organization_name:'Quarantine Relief NGO',registration_number:'QRN-2026-01',legal_type:'Society',representative_name:'Applicant Person',representative_title:'Director',email:'qr@example.test',phone:'03001234567',address:'Main Road, Sindh, Pakistan',website:''},[sindh],['Education'],0]);
  await assert.rejects(()=>call('begin_partner_ngo_document_upload',[app,'registration.pdf','application/pdf',120,'registration_proof','not-a-hash']),/SHA-256/);
  appDoc=await call('begin_partner_ngo_document_upload',[app,'registration.pdf','application/pdf',120,'registration_proof',HASH]);
  assert.equal(appDoc.scan_status,'pending');
  assert.equal(appDoc.sha256_hash,HASH);
  await root();
  await db.query("insert into storage.objects(bucket_id,name,metadata) values('poem-ngo-applications',$1,$2)",[appDoc.object_path,{size:120,mimetype:'application/pdf'}]);
  await as('applicant');
  await call('finish_partner_ngo_document_upload',[appDoc.id]);
  await call('finish_partner_ngo_document_upload',[appDoc.id]); // idempotent
  const row=await one('select state,scan_status from public.partner_ngo_application_documents where id=$1',[appDoc.id]);
  assert.deepEqual([row.state,row.scan_status],['quarantined','pending']);
  await assert.rejects(()=>call('partner_ngo_document_download_path',[appDoc.id]),/quarantined/);
  await as('manager');
  await assert.rejects(()=>call('partner_ngo_document_download_path',[appDoc.id]),/quarantined/);
  assert.equal((await rows("select * from storage.objects where bucket_id='poem-ngo-applications' and name=$1",[appDoc.object_path])).length,0);
  // Submit accepts quarantined proof; approval and review refuse.
  await as('applicant');
  const a=await one('select version from public.partner_ngo_applications where id=$1',[app]);
  await call('submit_partner_ngo_application',[app,a.version]);
  await as('manager');
  const d=await one('select version from public.partner_ngo_application_documents where id=$1',[appDoc.id]);
  await assert.rejects(()=>call('review_partner_ngo_document',[appDoc.id,'accepted','Evidence accepted.',d.version]),/quarantined/);
  const a2=await one('select version from public.partner_ngo_applications where id=$1',[app]);
  await assert.rejects(()=>call('review_partner_ngo_application',[app,'approved','Approving now.',a2.version]),/quarantined/);
});

await ok('release requires reviewer + reason; then review and approval proceed',async()=>{
  await as('applicant');
  await assert.rejects(()=>call('release_partner_ngo_document_from_quarantine',[appDoc.id,'Releasing my own document.']),/permission/i);
  await as('manager');
  await assert.rejects(()=>call('release_partner_ngo_document_from_quarantine',[appDoc.id,'no']),/reason/);
  const mismatch=await call('release_partner_ngo_document_from_quarantine',[appDoc.id,'Verified hash against source copy.','b'.repeat(64)]);
  assert.deepEqual([mismatch.released,mismatch.reason],[false,'hash_mismatch']);
  const flagged=await one('select state,scan_status,hash_mismatch from public.partner_ngo_application_documents where id=$1',[appDoc.id]);
  assert.deepEqual([flagged.state,flagged.scan_status,flagged.hash_mismatch],['quarantined','fail',true]);
  await assert.rejects(()=>call('release_partner_ngo_document_from_quarantine',[appDoc.id,'Releasing without verified hash.']),/verified SHA-256/);
  const released=await call('release_partner_ngo_document_from_quarantine',[appDoc.id,'Verified hash matches pinned digest.',HASH]);
  assert.equal(released.released,true);
  const row=await one('select state,scan_status,hash_mismatch,quarantine_released_by from public.partner_ngo_application_documents where id=$1',[appDoc.id]);
  assert.deepEqual([row.state,row.scan_status,row.hash_mismatch],[ 'ready','manual_release',false]);
  assert.equal(row.quarantine_released_by,ids.manager);
  assert.equal(await call('partner_ngo_document_download_path',[appDoc.id]),appDoc.object_path);
  const d=await one('select version from public.partner_ngo_application_documents where id=$1',[appDoc.id]);
  await call('review_partner_ngo_document',[appDoc.id,'accepted','Evidence accepted.',d.version]);
  const a=await one('select version from public.partner_ngo_applications where id=$1',[app]);
  const orgId=await call('review_partner_ngo_application',[app,'approved','Identity and evidence verified.',a.version]);
  assert.ok(orgId);
  const events=await rows('select event_type from public.organization_document_quarantine_events where application_document_id=$1 order by id',[appDoc.id]);
  assert.deepEqual(events.map(e=>e.event_type),['quarantined','hash_mismatch','manual_release']);
});

// --- Compliance documents ---
await ok('compliance document quarantines; independent release, scan service-role only',async()=>{
  await as('orgadmin');
  await assert.rejects(()=>call('reserve_organization_document',[org,'compliance.pdf','application/pdf',123,null,'bad']),/SHA-256/);
  const doc=await call('reserve_organization_document',[org,'compliance.pdf','application/pdf',123,null,HASH]);
  await root();
  await db.query("insert into storage.objects(bucket_id,name,metadata) values('fieldlance-org-compliance',$1,$2)",[doc.object_path,{size:123,mimetype:'application/pdf'}]);
  await as('orgadmin');
  await call('finish_organization_document',[doc.id]);
  const row=await one('select state,scan_status,version from public.organization_compliance_documents where id=$1',[doc.id]);
  assert.deepEqual([row.state,row.scan_status],['quarantined','pending']);
  await assert.rejects(()=>call('organization_document_download_path',[doc.id]),/quarantined/);
  assert.equal((await rows("select * from storage.objects where bucket_id='fieldlance-org-compliance' and name=$1",[doc.object_path])).length,0);
  await assert.rejects(()=>call('release_organization_document_from_quarantine',[doc.id,'Releasing my own upload.']),/permission|Independent/i);
  await assert.rejects(()=>call('record_organization_document_scan_result',[doc.id,'pass','scanner-x',HASH]),/permission/);
  await as('manager');
  await assert.rejects(()=>call('review_organization_document',[doc.id,'accepted','Reviewed evidence',row.version]),/quarantined/);
  const released=await call('release_organization_document_from_quarantine',[doc.id,'Compliance evidence inspected and released.']);
  assert.equal(released.released,true);
  assert.equal(await call('organization_document_download_path',[doc.id]),doc.object_path);
  const d=await one('select version from public.organization_compliance_documents where id=$1',[doc.id]);
  await call('review_organization_document',[doc.id,'accepted','Reviewed evidence',d.version]);

  // Second doc: service-role scan pass releases; authenticated cannot.
  await as('orgadmin');
  const doc2=await call('reserve_organization_document',[org,'scan.pdf','application/pdf',50,null,HASH]);
  await root();
  await db.query("insert into storage.objects(bucket_id,name,metadata) values('fieldlance-org-compliance',$1,$2)",[doc2.object_path,{size:50,mimetype:'application/pdf'}]);
  await as('orgadmin');
  await call('finish_organization_document',[doc2.id]);
  await db.exec('RESET ROLE');await db.exec('SET ROLE service_role');
  const scanned=await call('record_organization_document_scan_result',[doc2.id,'pass','scanner-x',HASH]);
  assert.equal(scanned.released,true);
  await as('orgadmin');
  const row2=await one('select state,scan_status,scanner from public.organization_compliance_documents where id=$1',[doc2.id]);
  assert.deepEqual([row2.state,row2.scan_status,row2.scanner],['ready','pass','scanner-x']);
  // Delete pair removes quarantined/ready compliance docs.
  const path=await call('begin_organization_document_delete',[doc2.id]);
  await root();
  await db.query("delete from storage.objects where bucket_id='fieldlance-org-compliance' and name=$1",[path]);
  await as('orgadmin');
  await call('finish_organization_document_delete',[doc2.id]);
  assert.equal((await one('select state from public.organization_compliance_documents where id=$1',[doc2.id])).state,'deleted');
});

await ok('legacy documents are labelled legacy_unscanned and still downloadable',async()=>{
  await root();
  const legacy=await one("insert into public.organization_compliance_documents(organization_id,uploaded_by,file_name,mime_type,byte_size,object_path,state) values($1,$2,'legacy.pdf','application/pdf',10,$3,'ready') returning id,object_path,scan_status",[org,ids.orgadmin,`${org}/legacy-doc`]);
  assert.equal(legacy.scan_status,'legacy_unscanned');
  await db.query("insert into storage.objects(bucket_id,name,metadata) values('fieldlance-org-compliance',$1,$2)",[legacy.object_path,{size:10,mimetype:'application/pdf'}]);
  await as('orgadmin');
  assert.equal(await call('organization_document_download_path',[legacy.id]),legacy.object_path);
});

await ok('migration and UI use one closure path and quarantine labels',async()=>{
  const mig=readFileSync('supabase/migrations/20261013000870_closure_unification_org_document_quarantine.sql','utf8');
  assert.match(mig,/advance_project_closure\(\s*p_id, 'collection_closed'/);
  assert.match(mig,/organization_document_quarantine_events/);
  const detail=readFileSync('src/features/surveys/SurveyProjectDetail.tsx','utf8');
  assert.doesNotMatch(detail,/close_survey_project/);
  assert.match(detail,/advance_project_closure/);
  const settings=readFileSync('src/features/organizations/OrganizationSettings.tsx','utf8');
  assert.match(settings,/validateFile/);
  assert.match(settings,/quarantineLabel/);
  const wizard=readFileSync('src/features/organizations/PartnerNgoApplication.tsx','utf8');
  assert.match(wizard,/release_partner_ngo_document_from_quarantine/);
});

console.log(`\n${passed} closure + org-document quarantine scenarios passed.`);
await db.close();
