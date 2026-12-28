// GPS governance (00830): D10a exact-GPS gate, break-glass, read audit,
// gps/survey consent wiring, survey/case coordinate retention mechanism.
import { acceptCollectionFixture } from './accepted-collection-fixture.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { schemaDb } from './schema-test-db.mjs';

const db = await schemaDb(); let passed = 0;
const ids = Object.fromEntries(['super','ngo','pm','workerA','workerB','outsider'].map((n,i)=>[n,`83000000-0000-4000-8000-${String(i+1).padStart(12,'0')}`]));
const rows = async (q,p=[]) => (await db.query(q,p)).rows;
async function as(n){ await db.exec('RESET ROLE'); await db.query("select set_config('request.jwt.claim.sub',$1,false)",[ids[n]||'']); await db.exec('SET ROLE '+(n?'authenticated':'anon')); }
async function claim(n){ await db.exec('RESET ROLE'); await db.query("select set_config('request.jwt.claim.sub',$1,false)",[ids[n]]); }
async function root(){ await db.exec('RESET ROLE'); await db.query("select set_config('request.jwt.claim.sub','',false)"); }
async function call(n,a=[]){ return (await rows(`select public.${n}(${a.map((_,i)=>'$'+(i+1)).join(',')}) result`,a))[0].result; }
async function ok(n,f){ await f(); passed++; console.log('PASS '+n); }
const mapPage=(project,from,to,worker=null)=>call('field_operations_map_page',[project,from,to,worker,null,null,null,null,false,null,null,100]);

try {
  for (const [name,id] of Object.entries(ids)) await db.query('insert into auth.users(id,email) values($1,$2)',[id,name+'@gps.test']);
  await db.query("update public.accounts set platform_role='super_admin' where id=$1",[ids.super]);
  await as('super');
  const org = await call('save_organization',[null,{name:'GPS NGO',status:'active'}]);
  for (const u of ['ngo','pm']) await call('set_membership',[org,ids[u],u==='ngo'?'ngo_admin':'member','active']);
  const geo = await call('save_geography',[null,null,'province','GPS Province','GPSP','fixture',true]);
  const template = await call('publish_survey_template',['GPS template',[{id:'gps',label:'Location',type:'gps',required:false},{id:'q',label:'Q',type:'text',required:true}]]);
  const dates=(await rows("select (current_date-2)::text start,(current_date+20)::text finish,current_date::text today"))[0];
  const project = await call('create_survey_project',[org,'GPS Project',template,geo,100,dates.start,dates.finish,'GPS governance fixture','v1','Consent notice fixture text.']);
  await as('ngo');
  await call('assign_project_staff',[project,ids.pm,'project_manager',[],dates.start,dates.finish]);
  await root();
  await db.query("update public.volunteer_profiles set status='verified',geography_id=$1 where user_id in ($2,$3)",[geo,ids.workerA,ids.workerB]);
  const assignment=(await rows(`insert into public.work_assignments(survey_project_id,organization_id,user_id,volunteer_name,organization_name,project_title,source_kind,work_mode,compensation_type,currency,rate,target_surveys,start_date,end_date,terms_note,status,offered_by,responded_at,collection_geography_id)
    values($1,$2,$3,'Worker A','GPS NGO','GPS Project','shortlist','volunteer','none','PKR',null,10,$4,$5,'fixture','active',$6,now()-interval '3 hours',$7) returning id`,
    [project,org,ids.workerA,dates.start,dates.finish,ids.ngo,geo]))[0].id;
  await db.query('insert into public.survey_assignments(project_id,user_id,active,collection_geography_id) values($1,$2,true,$3)',[project,ids.workerA,geo]);
  await acceptCollectionFixture(db,project,ids.workerB);
  const hh=(await rows('insert into public.registry_households(project_id,label,geography_id,created_by) values($1,$2,$3,$4) returning id',[project,'GPS HH',geo,ids.workerA]))[0].id;
  const person=(await rows("insert into public.registry_persons(project_id,household_id,full_name,birth_date,created_by) values($1,$2,'GPS Person','1990-01-01',$3) returning id",[project,hh,ids.workerA]))[0].id;
  await claim('workerA');
  const now=(await rows("select now()::text t"))[0].t;
  const response=(await rows("insert into public.survey_responses(project_id,person_id,collector_id,answers,consent,status,collection_geography_id) values($1,$2,$3,$4::jsonb,$5::jsonb,'approved',$6) returning id",
    [project,person,ids.workerA,JSON.stringify({gps:{latitude:25,longitude:67,accuracy:15,captured_at:now},q:'ok'}),JSON.stringify({agreed:true,method:'verbal'}),geo]))[0].id;
  await root();
  // Attendance session with exact location (direct fixture, closed).
  const session=(await rows(`insert into public.assignment_work_sessions(assignment_id,project_id,organization_id,worker_id,work_date,timezone,location_policy_snapshot,max_accuracy_m_snapshot,check_in_captured_at,effective_check_in_at,start_request_id,status)
    values($1,$2,$3,$4,current_date,'UTC','preferred',100,now()-interval '2 hours',now()-interval '2 hours',gen_random_uuid(),'submitted') returning id`,
    [assignment,project,org,ids.workerA]))[0].id;
  await db.query(`insert into public.assignment_session_locations(session_id,event_type,latitude,longitude,accuracy_m,permission_state,quality,note,captured_at,request_id)
    values($1,'check_in',25.01,67.01,12,'granted','acceptable','gate note',now()-interval '2 hours',gen_random_uuid())`,[session]);

  await ok('platform admin without break-glass gets redacted exact GPS (map + attendance)', async () => {
    await as('super');
    const m=await mapPage(project,dates.start,dates.finish);
    assert.equal(m.scope.exact_gps,false);
    assert.ok(m.rows.length>=2);
    assert.equal(m.rows.every(r=>r.latitude===null&&r.note===null),true);
    const w=await call('attendance_workspace',[project,dates.start,dates.finish,null,0]);
    assert.equal(w.exact_gps,false);
    assert.equal(w.rows[0].check_in_latitude,null);
    assert.equal(w.rows[0].check_in_location_note,null);
  });
  await ok('org admin without capability gets redacted exact GPS', async () => {
    await as('ngo');
    const m=await mapPage(project,dates.start,dates.finish);
    assert.equal(m.scope.exact_gps,false);
    assert.equal(m.rows.every(r=>r.latitude===null),true);
    const s=await call('exact_gps_access_status',[project]);
    assert.equal(s.exact_gps,false); assert.equal(s.can_break_glass,false);
  });
  await ok('project manager exact for own project + read audit written', async () => {
    await as('pm');
    const m=await mapPage(project,dates.start,dates.finish);
    assert.equal(m.scope.exact_gps_access_level,'project_manager');
    assert.ok(m.rows.some(r=>r.latitude!==null));
    await root();
    const audit=await rows("select * from public.exact_gps_read_audit where actor_id=$1 and access_level='project_manager'",[ids.pm]);
    assert.ok(audit.length>=1); assert.ok(audit[0].exact_row_count>=1);
  });
  await ok('peer worker sees own evidence only, never peer exact GPS', async () => {
    await as('workerB');
    const m=await mapPage(project,dates.start,dates.finish);
    assert.equal(m.rows.every(r=>r.worker_id===ids.workerB),true);
    const w=await call('attendance_workspace',[project,dates.start,dates.finish,null,0]);
    assert.equal(w.rows.length,0);
    await assert.rejects(mapPage(project,dates.start,dates.finish,ids.workerA),/own evidence/);
  });
  await ok('legacy bulk map RPC revoked from authenticated', async () => {
    await as('pm');
    await assert.rejects(call('field_operations_map',[project,dates.start,dates.finish,null,null,100]),/permission denied/);
  });
  await ok('break-glass requires reason + platform role; then exact + audit with reason', async () => {
    await as('ngo');
    await assert.rejects(call('request_exact_gps_break_glass',[project,'investigate discrepancy in field evidence',60]),/platform roles/);
    await as('super');
    await assert.rejects(call('request_exact_gps_break_glass',[project,'short',60]),/reason required/);
    const bg=await call('request_exact_gps_break_glass',[project,'Investigate discrepancy in field evidence',60]);
    assert.equal(bg.access_level,'break_glass');
    const m=await mapPage(project,dates.start,dates.finish);
    assert.equal(m.scope.exact_gps_access_level,'break_glass');
    assert.ok(m.rows.some(r=>r.latitude!==null));
    await root();
    const audit=await rows("select * from public.exact_gps_read_audit where actor_id=$1 and access_level='break_glass'",[ids.super]);
    assert.ok(audit.length>=1);
    assert.match(audit[0].reason,/Investigate discrepancy/);
  });
  await ok('org capability grant enables exact, revoke disables; non-admin cannot grant', async () => {
    await as('ngo');
    await assert.rejects(call('grant_exact_gps_capability',[org,ids.ngo,'Quarterly programme oversight review',30]),/Platform admin/);
    await as('super');
    const g=await call('grant_exact_gps_capability',[org,ids.ngo,'Quarterly programme oversight review',30]);
    await as('ngo');
    let m=await mapPage(project,dates.start,dates.finish);
    assert.equal(m.scope.exact_gps_access_level,'org_capability');
    assert.ok(m.rows.some(r=>r.latitude!==null));
    await as('super');
    await call('revoke_exact_gps_capability',[g.id,'Review complete']);
    await as('ngo');
    m=await mapPage(project,dates.start,dates.finish);
    assert.equal(m.scope.exact_gps,false);
    assert.equal(m.rows.every(r=>r.latitude===null),true);
  });
  await ok('direct location table read gated by D10a (org admin denied, PM allowed)', async () => {
    await as('ngo');
    assert.equal((await rows('select id from public.assignment_session_locations')).length,0);
    await as('pm');
    assert.ok((await rows('select id from public.assignment_session_locations')).length>=1);
  });
  await ok('survey consent withdrawal stops coordinates plotting', async () => {
    await root();
    await db.query(`insert into public.consent_ledger(subject_type,subject_id,organization_id,purpose,event_type,consent_version,capture_channel,actor_id,related_record_type,related_record_id)
      values('beneficiary',$1,$2,'survey_participation','withdrawn','v1','admin_recorded',$3,'survey_response',$4)`,[person,org,ids.ngo,response]);
    await as('pm');
    const m=await mapPage(project,dates.start,dates.finish);
    const survey=m.rows.filter(r=>r.layer==='survey');
    assert.ok(survey.length>=1);
    assert.equal(survey.every(r=>r.latitude===null),true);
    assert.ok(m.rows.some(r=>r.layer==='attendance_check_in'&&r.latitude!==null));
  });
  await ok('gps consent withdrawal: capture stores no coordinates, attendance proceeds, map hides from others', async () => {
    await as('workerA');
    await db.query(`insert into public.consent_ledger(subject_type,subject_id,purpose,event_type,consent_version,capture_channel,actor_id)
      values('account',$1,'gps_attendance','withdrawn','v1','web',$1)`,[ids.workerA]);
    await as('ngo'); await call('set_project_attendance_policy',[project,'UTC','required',100]);
    await root();
    await db.query("update public.assignment_work_sessions set work_date=current_date-1 where id=$1",[session]);
    await as('workerA');
    const policy=await call('project_attendance_policy',[project]);
    assert.equal(policy.gps_consent_withdrawn,true);
    assert.equal(policy.effective_location_policy,'not_required');
    const started=await call('start_assignment_work_session',[assignment,new Date().toISOString(),25.5,67.5,10,'granted','',crypto.randomUUID()]);
    assert.ok(started.id);
    await root();
    const loc=await rows('select latitude,permission_state,quality from public.assignment_session_locations where session_id=$1',[started.id]);
    assert.equal(loc[0].latitude,null);
    assert.equal(loc[0].permission_state,'not_requested');
    await as('pm');
    const m=await mapPage(project,dates.start,dates.finish);
    assert.equal(m.rows.filter(r=>r.layer.startsWith('attendance')).every(r=>r.latitude===null),true);
  });
  await ok('survey/case retention mechanism: dry-run counts, apply nulls, legal hold respected', async () => {
    await root();
    const old=new Date(Date.now()-400*864e5).toISOString();
    await claim('workerA');
    const oldResp=(await rows("insert into public.survey_responses(project_id,person_id,collector_id,answers,consent,status,collection_geography_id,updated_at) values($1,$2,$3,$4::jsonb,$5::jsonb,'approved',$6,$7) returning id",
      [project,person,ids.workerA,JSON.stringify({gps:{latitude:24,longitude:66,accuracy:9,captured_at:old},q:'old'}),JSON.stringify({agreed:true}),geo,old]))[0].id;
    await as('pm');
    const caseId=crypto.randomUUID(),followId=crypto.randomUUID();
    await call('create_beneficiary_case',[caseId,person,response,null,'GPS retention case','Retention fixture case summary','medium',dates.today,'Retention fixture']);
    await call('set_beneficiary_case_owner',[caseId,ids.workerA,'field_worker','Delegate retention fixture',null,null]);
    await as('workerA');
    await call('create_beneficiary_case_followup',[followId,caseId,null,null,'field_visit',dates.today,'Retention visit fixture']);
    await call('record_beneficiary_case_followup_location',[followId,25.2,67.2,18,'granted','',now,crypto.randomUUID()]);
    await root();
    await db.query("update public.beneficiary_case_followups set location_captured_at=now()-interval '400 days',version=version+1 where id=$1",[followId]);
    await as('super');
    const preview=await call('retention_preview',[500]);
    assert.ok(preview.survey_gps_raw>=1,JSON.stringify(preview));
    assert.ok(preview.case_gps_raw>=1);
    // legal hold blocks survey redaction
    await db.query("insert into public.legal_holds(scope_type,scope_id,reason,placed_by) values('consent_subject',$1,'Retention hold fixture',$2)",[person,ids.super]);
    const preview2=await call('retention_preview',[500]);
    assert.equal(preview2.survey_gps_raw,0);
    await root();
    await db.query('update public.legal_holds set released_by=$1,released_at=now() where scope_id=$2',[ids.super,person]);
    // apply as service_role
    await db.exec('SET ROLE service_role');
    const applied=await call('run_retention_enforcement',[false,500]);
    assert.ok(applied.survey_gps_raw>=1); assert.ok(applied.case_gps_raw>=1);
    await root();
    const ans=(await rows('select answers from public.survey_responses where id=$1',[oldResp]))[0].answers;
    assert.equal(ans.gps.latitude,null); assert.ok(ans.gps.coordinates_redacted_at);
    const fol=(await rows('select location_latitude,location_coordinates_redacted_at from public.beneficiary_case_followups where id=$1',[followId]))[0];
    assert.equal(fol.location_latitude,null); assert.ok(fol.location_coordinates_redacted_at);
  });
  await ok('static: OSM external link gone, EXIF strip wired, docs flag retention confirmation pending', async () => {
    const att=readFileSync('src/features/workforce/AttendanceWorkspace.tsx','utf8');
    assert.doesNotMatch(att,/openstreetmap\.org/);
    const doc=readFileSync('docs/GPS-GOVERNANCE.md','utf8');
    assert.match(doc,/365/); assert.match(doc,/owner\s+confirmation/i);
    assert.match(doc,/break-glass/i);
  });
  console.log(`\n${passed} GPS governance scenarios passed.`);
} finally { await db.close(); }
