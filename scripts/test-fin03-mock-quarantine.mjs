// FIN-03 mock wallet quarantine regression (migration 00850).
// A mock-verified wallet must be unpayable at every money step (request,
// approve, start, settle, allocation, payment event, mock success), cannot
// be silently upgraded through application roles, and legacy in-flight mock
// withdrawals can only unwind (cancel/fail/reverse). The non-mock path is
// exercised with a direct-fixture production-verified wallet (service/direct
// provenance is the only mint until the 2.46 verification decision).
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {schemaDb} from './schema-test-db.mjs';

let passed=0;
const ok=async(name,fn)=>{await fn();passed+=1;console.log(`PASS ${name}`);};
const db=await schemaDb();
await db.exec("update app_private.wallet_capabilities set sandbox_enabled=true where singleton");
await db.exec(`create or replace function extensions.gen_salt(kind text,cost integer) returns text language sql volatile as $$ select '$mock$'||substr(md5(random()::text||clock_timestamp()::text),1,16) $$;
create or replace function extensions.crypt(secret text,salt text) returns text language sql immutable as $$ select '$mock$'||split_part(salt,'$',3)||'$'||md5(secret||split_part(salt,'$',3)) $$;`);
const ids=Object.fromEntries(['super','admin2','ngo','worker','outsider'].map((n,i)=>[n,`b5030000-0000-4000-8000-${String(i+1).padStart(12,'0')}`]));
const rows=async(q,p=[])=>(await db.query(q,p)).rows;
const one=async(q,p=[])=>(await rows(q,p))[0];
async function as(name){await db.exec('RESET ROLE');await db.query("select set_config('request.jwt.claim.sub',$1,false)",[name?ids[name]:'']);await db.exec(`SET ROLE ${name?'authenticated':'anon'}`)}
async function root(){await db.exec('RESET ROLE');await db.query("select set_config('request.jwt.claim.sub','',false)");}
async function call(name,args=[]){return (await rows(`select public.${name}(${args.map((_,i)=>'$'+(i+1)).join(',')}) result`,args))[0].result}

for(const [name,id] of Object.entries(ids))await db.query('insert into auth.users(id,email,raw_user_meta_data) values($1,$2,$3::jsonb)',[id,`${name}@example.test`,JSON.stringify({full_name:name})]);
await db.query("update public.accounts set platform_role='super_admin' where id=$1",[ids.super]);
await db.query("update public.accounts set platform_role='admin' where id=$1",[ids.admin2]);
await as('super');
const org=await call('save_organization',[null,{name:'Fin03 NGO',status:'active'}]);
await call('set_membership',[org,ids.ngo,'ngo_admin','active']);
const province=await call('save_geography',[null,null,'province','Fin03 Province','F1P','Fixture',true]);
const division=await call('save_geography',[null,province,'division','Fin03 Division','F1D','Fixture',true]);
const district=await call('save_geography',[null,division,'district','Fin03 District','F1X','Fixture',true]);
const taluka=await call('save_geography',[null,district,'taluka','Fin03 Taluka','F1T','Fixture',true]);
await root();
await db.query("update public.volunteer_profiles set status='verified',geography_id=$1,details=jsonb_build_object('full_name','worker','skills','Survey','languages','Urdu','availability','Full-time'),version=version+1 where user_id=$2",[taluka,ids.worker]);
await as('super');
const template=await call('publish_survey_template',['Fin03 Template',[{id:'q',label:'Question',type:'text',required:true}]]);
const dates=(await rows("select ((now() at time zone 'UTC')::date-1)::text start,((now() at time zone 'UTC')::date+30)::text finish,(now() at time zone 'Asia/Karachi')::date::text today"))[0];
const project=await call('create_survey_project',[org,'Fin03 Paid Project',template,district,20,dates.start,dates.finish,'Validate reversal','v1','Explain and obtain consent.']);
await as('ngo');
let recruitment=await call('project_recruitment_status',[project]);
await call('set_project_recruitment_plan',[project,20,1,'open','Configure recruitment',recruitment.version]);
let compensation=await call('project_compensation_status',[project]);
await call('set_project_compensation_defaults',[project,'paid','daily_rate','PKR',10000,'PKR 10000 daily rate','Enable paid work',compensation.version,1]);
await as('super');
const source=await call('create_finance_funding_source',[org,'grant','Fin03 Grant','EWALLET-F3-1','PKR','Verified funding']);
await call('record_organization_funding',[source,100000,crypto.randomUUID(),'Record funding']);
await as('ngo');
await call('reserve_project_funding',[project,'PKR',50000,crypto.randomUUID(),'Reserve earnings']);
await as('worker');
const marketplace=await call('available_work_opportunities',[0,org,null,'paid','',null,null]);
const opp=marketplace.rows.find(r=>r.survey_project_id===project&&r.marketplace_origin==='project_auto');
const application=await call('apply_work_opportunity',[opp.id,'Available','Fin03 application',true]);
await as('ngo');
const appRow=(await rows('select version from public.work_applications where id=$1',[application]))[0];
await call('review_work_application',[application,'selected','Selected',appRow.version]);
const assignment=await call('create_work_assignment',[project,ids.worker,'application',application,'volunteer','none','USD',null,10,dates.start,dates.finish,'Perform field work.',1,null,crypto.randomUUID()]);
await as('worker');
const offered=(await rows('select version from public.work_assignments where id=$1',[assignment]))[0];
await call('respond_work_assignment',[assignment,'accepted',offered.version,crypto.randomUUID()]);
const times=(await rows("select now()::text start,(now()+interval '1 second')::text finish"))[0];
const started=await call('start_assignment_work_session',[assignment,times.start,24.8607,67.0011,20,'granted','',crypto.randomUUID()]);
const submitted=await call('checkout_assignment_work_session',[started.id,times.finish,24.8610,67.0020,25,'granted','','Completed field work.',crypto.randomUUID(),started.version]);
await as('ngo');
const approvedAtt=await call('review_attendance_session',[started.id,'approve','Verified attendance.',submitted.version]);
const unit=approvedAtt.payable_unit_id;
const unitRow=(await rows('select version from public.work_payable_units where id=$1',[unit]))[0];
await call('act_work_payable',[unit,'approve',null,'Approve entitlement',null,null,null,unitRow.version,crypto.randomUUID(),null]);
await as('worker');
const wallet=await call('save_my_e_wallet',['jazzcash','worker','03001234567']);
await as('super');
await call('simulate_mock_e_wallet_verification',[wallet,'verified',crypto.randomUUID()]);
await call('simulate_mock_e_wallet_activation',[wallet,crypto.randomUUID()]);
await root();await db.exec('update app_private.wallet_capabilities set sandbox_enabled=false');
await as('worker');
await call('configure_withdrawal_pin_secure',[null,'654321']);


const QUARANTINE=/Mock-verified e-wallet is quarantined: mock verification cannot move real ledger money \(FIN-03\)/;
const deny=(fn,re)=>assert.rejects(fn,re);
const counts=async()=>{await root();return one(`select
 (select count(*)::int from public.e_wallet_withdrawals) withdrawals,
 (select count(*)::int from public.e_wallet_withdrawal_allocations) allocations,
 (select count(*)::int from public.work_payable_events where kind='payment') payments,
 (select count(*)::int from public.e_wallet_manual_operations) manual_ops`);};

await ok('capabilities: production verification unavailable, mock quarantine on, manual settlement defaults off',async()=>{
  await as('worker');
  const cap=await call('wallet_capabilities',[]);
  assert.equal(cap.production_verification_available,false);
  assert.equal(cap.mock_quarantine,true);
  assert.equal(cap.payable_verification_mode,'production');
  const policy=await call('e_wallet_payout_policy',[]);
  assert.equal(policy.manual_settlement_enabled,false);
  // Enable manual policy so later refusals isolate quarantine, not policy.
  await as('super');
  await call('configure_e_wallet_payout_policy',[100,5000,100000,150,true]);
});

await ok('mock-verified wallet is flagged quarantined and withdrawal request is refused with no rows written',async()=>{
  await as('worker');
  const list=await call('my_e_wallets',[]);
  const row=list.rows.find(w=>w.id===wallet);
  assert.equal(row.verification_mode,'mock');
  assert.equal(row.quarantined,true);
  assert.equal(row.payable,false);
  assert.equal(row.withdrawal_eligible,false);
  const summary=await call('my_withdrawal_summary',['PKR']);
  assert.equal(summary.quarantined_wallets,1);
  assert.equal(summary.payable_wallets,0);
  const before=await counts();
  await as('worker');
  await deny(()=>call('request_e_wallet_withdrawal',[wallet,200,'654321',crypto.randomUUID()]),QUARANTINE);
  assert.deepEqual(await counts(),before);
});

let legacy,legacyAlloc;
await ok('legacy in-flight mock withdrawal: approve/start/settle/mock-success refused, mock failure unwinds',async()=>{
  // Direct-fixture legacy rows, as if created before quarantine existed.
  await root();
  legacy=crypto.randomUUID();
  await db.query(`insert into public.e_wallet_withdrawals(id,user_id,wallet_id,provider,account_title_snapshot,account_masked_snapshot,currency,amount,provider_mode,provider_reference,request_id)
    values($1,$2,$3,'jazzcash','worker','0300***4567','PKR',100,'mock',$4,$5)`,
    [legacy,ids.worker,wallet,'LEGACY-FIN03-'+legacy.slice(0,8),crypto.randomUUID()]);
  const unitRow=await one('select assignment_id from public.work_payable_units where id=$1',[unit]);
  legacyAlloc=(await one(`insert into public.e_wallet_withdrawal_allocations(withdrawal_id,unit_id,assignment_id,organization_id,project_id,currency,amount)
    values($1,$2,$3,$4,$5,'PKR',100) returning id,payment_request_id`,[legacy,unit,unitRow.assignment_id,org,project]));
  await as('super');
  const queueRow=(await call('admin_e_wallet_operations_queue',[null,null,500])).rows.find(r=>r.id===legacy);
  assert.equal(queueRow.quarantined,true);
  assert.equal(queueRow.wallet_verification_mode,'mock');
  await deny(()=>call('approve_manual_e_wallet_withdrawal',[legacy,queueRow.version,'Approve legacy mock payout',crypto.randomUUID()]),QUARANTINE);
  await root();
  await db.query("update public.e_wallet_withdrawals set status='approved',provider_mode='manual',approved_by=$2,version=version+1 where id=$1",[legacy,ids.super]);
  await as('super');
  const approvedRow=(await call('admin_e_wallet_operations_queue',[null,null,500])).rows.find(r=>r.id===legacy);
  await deny(()=>call('start_manual_e_wallet_withdrawal',[legacy,approvedRow.version,crypto.randomUUID()]),QUARANTINE);
  await root();
  await db.query("update public.e_wallet_withdrawals set status='processing',version=version+1 where id=$1",[legacy]);
  await as('admin2');
  await deny(()=>call('settle_manual_e_wallet_withdrawal',[legacy,'JC-FIN03-LEGACY',dates.today,'Settle legacy mock payout',crypto.randomUUID()]),QUARANTINE);
  await root();
  await db.query("update public.e_wallet_withdrawals set status='requested',provider_mode='mock',version=version+1 where id=$1",[legacy]);
  await db.exec('update app_private.wallet_capabilities set sandbox_enabled=true');
  await as('super');
  await deny(()=>call('simulate_mock_e_wallet_provider',[legacy,'succeeded',crypto.randomUUID()]),/Mock provider settlement is quarantined/);
  const failed=await call('simulate_mock_e_wallet_provider',[legacy,'failed',crypto.randomUUID()]);
  assert.equal(failed.status,'failed');
  await root();
  await db.exec('update app_private.wallet_capabilities set sandbox_enabled=false');
  const after=await counts();
  assert.equal(after.payments,0);
  assert.equal(after.manual_ops,0);
});

await ok('direct-write bypass attempts through application role are refused by triggers, not only grants',async()=>{
  await root();
  // Temporarily grant write access and disable RLS in this isolated DB to
  // prove the trigger layer itself (not grants/RLS) refuses the writes,
  // then restore both. Production keeps RPC-only deny-all access.
  await db.exec(`grant select,insert,update on public.e_wallets,public.e_wallet_withdrawals,public.e_wallet_withdrawal_allocations,public.e_wallet_manual_operations,public.work_payable_events to authenticated`);
  for(const t of ['e_wallets','e_wallet_withdrawals','e_wallet_withdrawal_allocations','e_wallet_manual_operations','work_payable_events'])
    await db.exec(`alter table public.${t} disable row level security`);
  try{
    await as('super');
    await deny(()=>db.query("update public.e_wallets set verification_mode='production',verification_reference='FORGED-REF-1' where id=$1",[wallet]),/cannot be upgraded to production/);
    await deny(()=>db.query(`insert into public.e_wallets(user_id,provider,account_title,account_number,status,verification_mode,verification_reference)
      values($1,'easypaisa','worker','923111234567','verified','production','FORGED-REF-2')`,[ids.worker]),/cannot be set to production/);
    await deny(()=>db.query(`insert into public.e_wallet_withdrawals(user_id,wallet_id,provider,account_title_snapshot,account_masked_snapshot,currency,amount,provider_mode,provider_reference,request_id)
      values($1,$2,'jazzcash','worker','0300***4567','PKR',100,'manual',$3,$4)`,[ids.worker,wallet,'BYPASS-'+crypto.randomUUID().slice(0,8),crypto.randomUUID()]),QUARANTINE);
    await root();
    const assignmentId=(await one('select assignment_id from public.work_payable_units where id=$1',[unit])).assignment_id;
    await as('super');
    await deny(()=>db.query(`insert into public.e_wallet_withdrawal_allocations(withdrawal_id,unit_id,assignment_id,organization_id,project_id,currency,amount)
      values($1,$2,$3,$4,$5,'PKR',100)`,[legacy,unit,assignmentId,org,project]),QUARANTINE);
    await deny(()=>db.query(`insert into public.e_wallet_manual_operations(withdrawal_id,provider,operation_kind,request_id,note,actor_id)
      values($1,'jazzcash','settlement',$2,'Bypass settlement',$3)`,[legacy,crypto.randomUUID(),ids.super]),QUARANTINE);
    await deny(()=>db.query(`insert into public.work_payable_events(unit_id,assignment_id,kind,amount,note,reference,occurred_on,actor_id,request_id,request_payload)
      values($1,$2,'payment',100,'Bypass payment',$3,current_date,$4,$5,'{"mode":"manual"}'::jsonb)`,
      [unit,assignmentId,'BYPASS-PAY-'+crypto.randomUUID().slice(0,8),ids.super,legacyAlloc.payment_request_id]),QUARANTINE);
    await deny(()=>db.query(`insert into public.work_payable_events(unit_id,assignment_id,kind,amount,note,reference,occurred_on,actor_id,request_id,request_payload)
      values($1,$2,'payment',100,'Mock payment',$3,current_date,$4,$5,'{"mode":"mock"}'::jsonb)`,
      [unit,assignmentId,'MOCK-PAY-'+crypto.randomUUID().slice(0,8),ids.super,crypto.randomUUID()]),QUARANTINE);
  }finally{
    await root();
    await db.exec(`revoke select,insert,update on public.e_wallets,public.e_wallet_withdrawals,public.e_wallet_withdrawal_allocations,public.e_wallet_manual_operations,public.work_payable_events from authenticated`);
    for(const t of ['e_wallets','e_wallet_withdrawals','e_wallet_withdrawal_allocations','e_wallet_manual_operations','work_payable_events'])
      await db.exec(`alter table public.${t} enable row level security`);
  }
  const after=await counts();
  assert.equal(after.payments,0);
  assert.equal(after.manual_ops,0);
});

await ok('mock re-verification cannot silently upgrade provenance',async()=>{
  await root();
  await db.exec('update app_private.wallet_capabilities set sandbox_enabled=true');
  await as('worker');
  const easy=await call('save_my_e_wallet',['easypaisa','worker','03111234567']);
  await root();
  // Fixture: pending wallet carrying production provenance; mock verify must reset it.
  await db.query("update public.e_wallets set verification_mode='production',verification_reference='FIXTURE-PENDING-1' where id=$1",[easy]);
  await as('super');
  assert.equal(await call('simulate_mock_e_wallet_verification',[easy,'verified',crypto.randomUUID()]),'verified');
  await call('simulate_mock_e_wallet_activation',[easy,crypto.randomUUID()]);
  await root();
  const row=await one('select verification_mode,status from public.e_wallets where id=$1',[easy]);
  assert.equal(row.status,'verified');
  assert.equal(row.verification_mode,'mock');
  await db.exec('update app_private.wallet_capabilities set sandbox_enabled=false');
  await as('worker');
  await deny(()=>call('request_e_wallet_withdrawal',[easy,100,'654321',crypto.randomUUID()]),QUARANTINE);
});

await ok('non-mock fixture-verified wallet still works end to end; mock success still cannot write ledger',async()=>{
  await root();
  await db.query("update public.e_wallets set verification_mode='production',verification_reference='FIXTURE-PROD-1' where id=$1",[wallet]);
  await as('worker');
  const list=await call('my_e_wallets',[]);
  const row=list.rows.find(w=>w.id===wallet);
  assert.equal(row.quarantined,false);
  assert.equal(row.payable,true);
  assert.equal(row.withdrawal_eligible,true);
  const w=await call('request_e_wallet_withdrawal',[wallet,200,'654321',crypto.randomUUID()]);
  assert.ok(w);
  await root();
  await db.exec('update app_private.wallet_capabilities set sandbox_enabled=true');
  await as('super');
  await deny(()=>call('simulate_mock_e_wallet_provider',[w,'succeeded',crypto.randomUUID()]),/Mock provider settlement is quarantined/);
  await root();
  await db.exec('update app_private.wallet_capabilities set sandbox_enabled=false');
  assert.equal((await counts()).payments,0);
  await as('super');
  let q=(await call('admin_e_wallet_operations_queue',[null,null,500])).rows.find(r=>r.id===w);
  assert.equal(q.quarantined,false);
  await call('approve_manual_e_wallet_withdrawal',[w,q.version,'Approve production-verified payout',crypto.randomUUID()]);
  q=(await call('admin_e_wallet_operations_queue',[null,null,500])).rows.find(r=>r.id===w);
  await call('start_manual_e_wallet_withdrawal',[w,q.version,crypto.randomUUID()]);
  await as('admin2');
  const settled=await call('settle_manual_e_wallet_withdrawal',[w,'JC-FIN03-001',dates.today,'Manual payout confirmed',crypto.randomUUID()]);
  assert.equal(settled.status,'succeeded');
  assert.equal((await counts()).payments,1);
  await as('worker');
  const summary=await call('my_withdrawal_summary',['PKR']);
  assert.equal(Number(summary.paid),200);
  assert.equal(summary.payable_wallets,1);
  // Reversal (unwind) remains available.
  await as('super');
  const reversed=await call('reverse_manual_e_wallet_withdrawal',[w,'JC-FIN03-REV-001','Provider transaction reversed',crypto.randomUUID()]);
  assert.equal(reversed.status,'reversed');
});

await ok('UI and docs flag quarantine and keep production verification unavailable',async()=>{
  const workerUi=readFileSync('src/features/payments/EWalletWithdrawalWorkspace.tsx','utf8');
  const opsUi=readFileSync('src/features/payments/WithdrawalOperationsWorkspace.tsx','utf8');
  const sandboxUi=readFileSync('src/features/payments/MockEWalletSandbox.tsx','utf8');
  const doc=readFileSync('docs/MOCK-WALLET-QUARANTINE-FIN03.md','utf8');
  assert.match(workerUi,/Quarantined/);
  assert.match(workerUi,/mock verification cannot/i);
  assert.match(opsUi,/quarantined/i);
  assert.match(sandboxUi,/Success \(quarantined\)/);
  assert.match(doc,/00850/);
  assert.match(doc,/2\.46/);
});

console.log(`\n${passed} FIN-03 mock wallet quarantine scenarios passed.`);
await db.close();
