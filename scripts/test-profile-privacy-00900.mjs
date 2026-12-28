// Profile privacy package 00900 (volunteers audit V-1/B-03):
// minimal search card, tier-redacted detail RPC, read audit,
// column-scoped direct SELECT, allowlist rendering.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {schemaDb} from './schema-test-db.mjs';

let passed=0;
const ok=async(name,fn)=>{await fn();passed+=1;console.log(`PASS ${name}`);};

const db=await schemaDb();
const rows=async(q,p=[])=>(await db.query(q,p)).rows;
const one=async(q,p=[])=>(await rows(q,p))[0];
const ids=Object.fromEntries(['vm','ngo','peer','worker','member'].map((n,i)=>
  [n,`90000000-0000-4000-8000-${String(i+1).padStart(12,'0')}`]));
async function as(name){
  await db.exec('RESET ROLE');
  await db.query("select set_config('request.jwt.claim.sub',$1,false)",[name?ids[name]:'']);
  await db.exec('SET ROLE '+(name?'authenticated':'anon'));
}
async function root(){
  await db.exec('RESET ROLE');
  await db.query("select set_config('request.jwt.claim.sub','',false)");
}
const call=async(name,args)=>(await one(
  `select public.${name}(${args.map((_,i)=>'$'+(i+1)).join(',')}) result`,args)).result;
const search=(org)=>call('search_volunteers',[org,'',null,'','','','','',0]);
const detail=(user,org=null)=>call('get_volunteer_profile',[user,org]);

// Fixtures (root-seeded; assertions run as authenticated callers).
for(const [name,id] of Object.entries(ids))
  await db.query('insert into auth.users(id,email,raw_user_meta_data) values($1,$2,$3::jsonb)',
    [id,name+'@example.test',JSON.stringify({full_name:name})]);
await db.query("update public.accounts set platform_role='volunteer_manager' where id=$1",[ids.vm]);
const org=(await one("insert into public.organizations(name,status) values('Privacy NGO','active') returning id")).id;
const geo=(await one("insert into public.geographies(kind,name,code) values('district','Privacy District','PRIV-D') returning id")).id;
await db.query("insert into public.organization_memberships(organization_id,user_id,role,status) values($1,$2,'ngo_admin','active')",[org,ids.ngo]);
await db.query("insert into public.organization_memberships(organization_id,user_id,role,status) values($1,$2,'member','active')",[org,ids.member]);
const secretDetails={
  full_name:'Worker One',phone:'03001112223',address:'House 9, Secret Street',
  area:'House 9, Secret Street',union_council:'Secret UC',skills:'Survey',
  languages:'Urdu',availability:'Weekends',education:'Bachelor',
  references:JSON.stringify([{id:'r1',name:'Ref Person',phone:'03009998887',email:'ref@example.test'}]),
  future_sensitive_key:'must-never-disclose',
};
for(const who of ['worker','member'])
  await db.query("update public.volunteer_profiles set details=$1,status='verified',geography_id=$2,photo_path=$3 where user_id=$4",
    [secretDetails,geo,ids[who]+'/profile',ids[who]]);
// Pending invitation: weak relationship only.
const opp=(await one(`insert into public.work_opportunities
  (organization_id,title,description,geography_id,start_date,end_date,reply_by,payment_type,created_by)
  values($1,'Fixture role','Fixture',$2,current_date,current_date+30,now()+interval '7 days','unpaid',$3)
  returning id`,[org,geo,ids.ngo])).id;
await db.query(`insert into public.work_invitations
  (opportunity_id,organization_id,user_id,volunteer_name,status,created_by)
  values($1,$2,$3,'Worker One','pending',$4)`,[opp,org,ids.worker,ids.ngo]);

await ok('search card: manager gets name/skills/area/availability/badge, no phone/address/references',async()=>{
  await as('vm');
  const r=await search(null);
  const card=r.rows.find(x=>x.user_id===ids.worker);
  assert.ok(card,'worker card present');
  assert.equal(card.details.full_name,'Worker One');
  assert.equal(card.details.skills,'Survey');
  assert.equal(card.details.availability,'Weekends');
  assert.equal(card.geography_id,geo);
  assert.equal(typeof card.independently_verified,'boolean');
  const raw=JSON.stringify(card);
  for(const leak of ['03001112223','Secret Street','Secret UC','03009998887','ref@example.test','must-never-disclose','photo_path','review_note'])
    assert.ok(!raw.includes(leak),'card leaks '+leak);
  assert.deepEqual(Object.keys(card.details).sort(),['availability','full_name','languages','skills']);
  await root();
});

await ok('search card: org searcher also gets minimal card only',async()=>{
  await as('ngo');
  const r=await search(org);
  const card=r.rows.find(x=>x.user_id===ids.worker);
  assert.ok(card,'invited worker visible to org');
  assert.ok(!JSON.stringify(card).includes('03001112223'),'no phone in org card');
  await root();
});

await ok('pending invitation does NOT unlock full profile (recruitment redaction)',async()=>{
  await as('ngo');
  const d=await detail(ids.worker,org);
  assert.equal(d.access_tier,'recruitment');
  assert.equal(d.redacted,true);
  assert.ok(d.withheld_fields.includes('phone'));
  assert.equal(d.details.education,'Bachelor','professional fields visible');
  const raw=JSON.stringify(d);
  for(const leak of ['03001112223','Secret Street','Secret UC','03009998887','must-never-disclose'])
    assert.ok(!raw.includes(leak),'recruitment detail leaks '+leak);
  assert.equal(d.photo_path,null,'photo withheld at recruitment tier');
  const photo=await one('select app_private.profile_photo_access($1,$2) ok',
    [ids.worker+'/profile','read']);
  assert.equal(photo.ok,false,'photo bytes refused at recruitment tier');
  await root();
});

await ok('accepted (active) assignment unlocks needed contact fields',async()=>{
  await root();
  await db.exec("set session_replication_role='replica'");
  const template=(await one(`insert into public.survey_templates(name,version,questions,created_by)
    values('Fixture',1,'[]'::jsonb,$1) returning id`,[ids.ngo])).id;
  const project=(await one(`insert into public.survey_projects
    (organization_id,title,template_id,geography_id,target,start_date,end_date,purpose,consent_version,consent_notice,created_by)
    values($1,'Fixture project',$2,$3,10,current_date,current_date+30,'Fixture','v1','Fixture',$4) returning id`,
    [org,template,geo,ids.ngo])).id;
  await db.query(`insert into public.work_assignments
    (survey_project_id,organization_id,user_id,volunteer_name,organization_name,project_title,
     source_kind,work_mode,compensation_type,target_surveys,start_date,end_date,status,collection_geography_id,offered_by)
    values($1,$2,$3,'Worker One','Privacy NGO','Fixture project','shortlist','volunteer','none',10,
     current_date,current_date+30,'offered',$4,$5)`,[project,org,ids.worker,geo,ids.ngo]);
  await db.exec("set session_replication_role='origin'");
  // Offered assignment alone: still recruitment.
  await as('ngo');
  let d=await detail(ids.worker,org);
  assert.equal(d.access_tier,'recruitment','offered assignment stays redacted');
  assert.ok(!JSON.stringify(d).includes('03001112223'));
  await root();
  await db.exec("set session_replication_role='replica'");
  await db.query("update public.work_assignments set status='active' where user_id=$1",[ids.worker]);
  await db.exec("set session_replication_role='origin'");
  await as('ngo');
  d=await detail(ids.worker,org);
  assert.equal(d.access_tier,'full');
  assert.equal(d.redacted,false);
  assert.equal(d.details.phone,'03001112223','accepted assignment gets phone');
  assert.equal(d.details.address,'House 9, Secret Street');
  assert.ok(JSON.stringify(d).includes('03009998887'),'references at full tier');
  assert.ok(!JSON.stringify(d).includes('must-never-disclose'),'unknown key never returned');
  assert.equal(d.photo_path,ids.worker+'/profile');
  await root();
});

await ok('active membership unlocks full profile for org admin',async()=>{
  await as('ngo');
  const d=await detail(ids.member,org);
  assert.equal(d.access_tier,'full');
  assert.equal(d.details.phone,'03001112223');
  await root();
});

await ok('staff verification need gets full profile; self gets own full profile',async()=>{
  await as('vm');
  const d=await detail(ids.worker,null);
  assert.equal(d.access_tier,'staff');
  assert.equal(d.details.phone,'03001112223');
  await as('worker');
  const own=await detail(ids.worker,null);
  assert.equal(own.access_tier,'self');
  assert.equal(own.details.phone,'03001112223');
  await root();
});

await ok('peer refused; unrelated org context refused; anon refused',async()=>{
  await as('peer');
  await assert.rejects(()=>detail(ids.worker,null),/not available/i);
  await assert.rejects(()=>detail(ids.worker,org),/not available/i);
  await assert.rejects(()=>search(null),/permission required/i);
  await as(null);
  await assert.rejects(()=>detail(ids.worker,null),/permission denied/i);
  await root();
});

await ok('audit row written on full and recruitment reads, not on self read',async()=>{
  const audit=await rows(`select actor_id,subject_id,organization_id,detail
    from public.audit_events where action='profile_read' order by id`);
  assert.ok(audit.some(a=>a.actor_id===ids.ngo&&a.subject_id===ids.worker
    &&a.detail.tier==='full'&&a.detail.contact_fields===true),'full read audited');
  assert.ok(audit.some(a=>a.actor_id===ids.ngo&&a.detail.tier==='recruitment'
    &&a.detail.contact_fields===false),'recruitment read audited');
  assert.ok(audit.some(a=>a.actor_id===ids.vm&&a.detail.tier==='staff'),'staff read audited');
  assert.ok(!audit.some(a=>a.actor_id===ids.worker),'self read not audited');
});

await ok('direct table SELECT: detail columns revoked, safe columns kept',async()=>{
  await as('vm');
  await assert.rejects(()=>rows('select details from public.volunteer_profiles'),/permission denied/i);
  await assert.rejects(()=>rows('select photo_path from public.volunteer_profiles'),/permission denied/i);
  await assert.rejects(()=>rows('select * from public.volunteer_profiles'),/permission denied/i);
  const safe=await rows('select user_id,status,geography_id,version,updated_at from public.volunteer_profiles');
  assert.ok(safe.length>=2,'safe columns readable under RLS');
  await as('peer');
  const peerRows=await rows('select user_id,status from public.volunteer_profiles');
  assert.deepEqual(peerRows.map(r=>r.user_id),[ids.peer],'peer sees only own safe row');
  await root();
  const col=async(c)=>(await one(
    'select has_column_privilege($1,$2,$3,$4) ok',
    ['authenticated','public.volunteer_profiles',c,'select'])).ok;
  assert.equal(await col('details'),false);
  assert.equal(await col('photo_path'),false);
  assert.equal(await col('review_note'),false);
  assert.equal(await col('status'),true);
});

await ok('photo access follows tiers (recruitment no, full/staff/self yes)',async()=>{
  const photo=async(who,subject)=>{
    await as(who);
    const r=await one('select app_private.profile_photo_access($1,$2) ok',
      [ids[subject]+'/profile','read']);
    await root();
    return r.ok;
  };
  assert.equal(await photo('peer','worker'),false,'peer no photo');
  assert.equal(await photo('ngo','member'),true,'full-tier org admin photo');
  assert.equal(await photo('vm','worker'),true,'staff photo');
  assert.equal(await photo('worker','worker'),true,'self photo');
});

await ok('frontend: allowlist rendering, unknown key cannot render, card normalization',async()=>{
  const view=readFileSync('src/features/volunteers/ProfileDetailsView.tsx','utf8');
  assert.match(view,/PROFILE_DETAIL_FIELDS/);
  assert.doesNotMatch(view,/Object\.entries\(details\)/,'no generic key rendering');
  const directory=readFileSync('src/features/volunteers/Directory.tsx','utf8');
  assert.match(directory,/normalizeDirectoryCard/);
  assert.doesNotMatch(directory,/\.details\.area|details as[^\n]*\)\.area/,'directory never reads details.area (home address)');
  const privacy=readFileSync('src/features/volunteers/profilePrivacy.ts','utf8');
  assert.match(privacy,/CARD_KEYS/);
  const shell=readFileSync('src/app/AppShell.tsx','utf8');
  assert.match(shell,/get_volunteer_profile/);
  assert.match(shell,/redacted/,'redaction state shown honestly');
  assert.match(shell,/pending-db/,'pre-push degradation state present');
});

console.log(`\n${passed} profile-privacy 00900 scenarios PASS`);
await db.close();
