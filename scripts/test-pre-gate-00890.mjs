// Pre-gate migration 00890: append-only grant revocation on 7 tables,
// RLS codification on 2 app_private deny-all tables, 73 hot FK indexes,
// pgcrypto pin. Hosted default-privilege residue does not exist in the
// PGlite replay, so the test first re-grants UPDATE/DELETE to
// authenticated on the 7 tables (simulating hosted state per database
// audit A1), then applies 00890 and asserts the grants are gone.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {schemaDb} from './schema-test-db.mjs';

let passed=0;
const ok=async(name,fn)=>{await fn();passed+=1;console.log(`PASS ${name}`);};

const APPEND_ONLY=['mfa_audit_events','mfa_recovery_requests','consent_ledger',
  'retention_policies','legal_holds','retention_deletion_proofs',
  'survey_capture_quarantine_events'];
// UPDATE is explicitly granted + policy-backed on these two (admin
// review / legal-hold release); only DELETE is residual there.
const UPDATE_KEPT=['mfa_recovery_requests','legal_holds'];
const RLS_TABLES=['wallet_capabilities','project_closure_finalization_guards'];
const MIGRATION='supabase/migrations/20261013000890_pre_gate_grants_rls_hot_fk_indexes.sql';
const migrationSql=readFileSync(MIGRATION,'utf8');
const indexNames=[...migrationSql.matchAll(/^create index ([a-z0-9_]+) on /gm)].map(m=>m[1]);

const db=await schemaDb('20261013000880_consent_ledger_hardening_org_doc_delete.sql');
const rows=async(q,p=[])=>(await db.query(q,p)).rows;
const one=async(q,p=[])=>(await rows(q,p))[0];
const priv=async(table,privilege)=>
  (await one('select has_table_privilege($1,$2,$3) ok',['authenticated','public.'+table,privilege])).ok;

await ok('precondition: hosted residue simulated, RLS still off in replay',async()=>{
  for(const t of APPEND_ONLY)
    await db.exec(`grant update, delete on public.${t} to authenticated`);
  for(const t of APPEND_ONLY){
    assert.equal(await priv(t,'update'),true,t+' update residue');
    assert.equal(await priv(t,'delete'),true,t+' delete residue');
  }
  for(const t of RLS_TABLES){
    const r=await one(`select relrowsecurity from pg_class c
      join pg_namespace n on n.oid=c.relnamespace
      where n.nspname='app_private' and c.relname=$1`,[t]);
    assert.equal(r.relrowsecurity,false,t+' RLS off before 00890 in replay');
  }
  assert.equal(indexNames.length,73,'migration declares 73 hot FK indexes');
  assert.equal(new Set(indexNames).size,73,'index names unique');
});

await db.exec(migrationSql);

await ok('grants: DELETE revoked on all 7, residual UPDATE revoked on 5, kept on 2',async()=>{
  for(const t of APPEND_ONLY){
    assert.equal(await priv(t,'update'),UPDATE_KEPT.includes(t),
      t+(UPDATE_KEPT.includes(t)?' update kept (explicit grant+policy)':' update revoked'));
    assert.equal(await priv(t,'delete'),false,t+' delete revoked');
    assert.equal((await one('select has_table_privilege($1,$2,$3) ok',
      ['anon','public.'+t,'delete'])).ok,false,t+' anon delete absent');
  }
});

await ok('grants: legitimate SELECT/INSERT paths preserved',async()=>{
  for(const t of APPEND_ONLY.filter(t=>t!=='consent_ledger'))
    assert.equal(await priv(t,'select'),true,t+' select preserved');
  // consent_ledger is column-scoped: select/insert columns survive,
  // detail/created_at stay server-filled (00880 contract).
  const col=async(c,p)=>(await one(
    'select has_column_privilege($1,$2,$3,$4) ok',
    ['authenticated','public.consent_ledger',c,p])).ok;
  assert.equal(await col('purpose','insert'),true,'consent insert column preserved');
  assert.equal(await col('purpose','select'),true,'consent select column preserved');
  assert.equal(await col('detail','insert'),false,'consent detail still server-filled');
  assert.equal(await col('created_at','insert'),false,'consent created_at still server-filled');
});

await ok('rls: enabled on both app_private tables, deny-all preserved (no policies)',async()=>{
  for(const t of RLS_TABLES){
    const r=await one(`select relrowsecurity from pg_class c
      join pg_namespace n on n.oid=c.relnamespace
      where n.nspname='app_private' and c.relname=$1`,[t]);
    assert.equal(r.relrowsecurity,true,t+' RLS enabled');
    const p=await one(`select count(*)::int n from pg_policies
      where schemaname='app_private' and tablename=$1`,[t]);
    assert.equal(p.n,0,t+' still has zero policies (deny-all)');
    assert.equal((await one('select has_table_privilege($1,$2,$3) ok',
      ['authenticated','app_private.'+t,'select'])).ok,false,t+' no authenticated grant');
  }
});

await ok('indexes: all 73 hot FK indexes exist and are valid',async()=>{
  const found=await rows(`select indexname from pg_indexes
    where indexname = any($1)`,[indexNames]);
  assert.equal(found.length,73,'all 73 indexes present');
  const invalid=await rows(`select c.relname from pg_index i
    join pg_class c on c.oid=i.indexrelid
    where c.relname = any($1) and not i.indisvalid`,[indexNames]);
  assert.equal(invalid.length,0,'no invalid indexes');
  // The one unindexed CASCADE FK is covered.
  assert.ok(indexNames.includes('partner_ngo_application_documents_applicant_fk'));
});

await ok('pgcrypto: pinned when available, fail-closed notice path otherwise',async()=>{
  const avail=await one(`select exists(select 1 from pg_available_extensions
    where name='pgcrypto') ok`);
  if(avail.ok){
    const ext=await one(`select n.nspname from pg_extension e
      join pg_namespace n on n.oid=e.extnamespace where e.extname='pgcrypto'`);
    assert.ok(ext,'pgcrypto installed');
    assert.equal(ext.nspname,'extensions','pgcrypto in extensions schema');
  }else{
    // PGlite replay: extension binary unavailable, migration must not
    // have failed and PIN probe stays fail-closed.
    const ready=await one('select app_private.withdrawal_pin_crypto_ready() ok');
    assert.equal(ready.ok,false,'PIN crypto fail-closed without pgcrypto');
  }
  // Idempotent: re-applying the pgcrypto block is a no-op.
  const block=migrationSql.match(/do \$\$[\s\S]*?\$\$;/)[0];
  await db.exec(block);
});

const userId='b8900000-0000-4000-8000-000000000001';
await db.query('insert into auth.users(id,email,raw_user_meta_data) values($1,$2,$3::jsonb)',
  [userId,'pregate@example.test',JSON.stringify({full_name:'pregate'})]);
async function asAuthenticated(){
  await db.exec('RESET ROLE');
  await db.query("select set_config('request.jwt.claim.sub',$1,false)",[userId]);
  await db.exec('SET ROLE authenticated');
}
async function root(){
  await db.exec('RESET ROLE');
  await db.query("select set_config('request.jwt.claim.sub','',false)");
}

await ok('negative: authenticated DELETE denied on all 7, UPDATE denied on the 5',async()=>{
  const cols={};
  for(const t of APPEND_ONLY)
    cols[t]=(await one(`select column_name from information_schema.columns
      where table_schema='public' and table_name=$1 and is_identity='NO'
      order by ordinal_position limit 1`,[t])).column_name;
  await asAuthenticated();
  for(const t of APPEND_ONLY){
    if(!UPDATE_KEPT.includes(t))
      await assert.rejects(()=>db.query(`update public.${t} set ${cols[t]}=${cols[t]}`),
        /permission denied/i,t+' update denied at grant layer');
    await assert.rejects(()=>db.query(`delete from public.${t}`),
      /permission denied/i,t+' delete denied at grant layer');
  }
  await root();
});

await ok('legitimate paths: consent self-insert and retention read still work',async()=>{
  await asAuthenticated();
  await db.query(`insert into public.consent_ledger
    (subject_type,subject_id,organization_id,purpose,event_type,consent_version,capture_channel,actor_id)
    values('account',$1,null,'gps_attendance','granted','v1','web',$1)`,[userId]);
  await db.query('select purpose from public.consent_ledger');
  await db.query('select * from public.retention_policies');
  await root();
  const n=await one('select count(*)::int n from public.consent_ledger where actor_id=$1',[userId]);
  assert.equal(n.n,1,'consent row appended');
});

console.log(`\n${passed} pre-gate 00890 scenarios PASS`);
