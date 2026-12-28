-- FIN-03 (pre-2.46 containment, 00850): mock-verified wallet quarantine.
--
-- Finding (finance/payments audit 2026-12-27, HIGH 1): verification_mode could
-- only ever be 'mock' and production verification is hard-coded unavailable,
-- yet request/approve/settle never checked provenance, manual settlement
-- defaulted enabled, and mock provider success wrote real work_payable_events
-- payment rows (finance bridge COMMITTED->SPENT). A mock name-match could
-- therefore reach real manual payout / consume real earnings.
--
-- Containment design:
--  1. Provenance: verification_mode gains the reserved value 'production'.
--     No application RPC can mint it: a trigger refuses any non-internal
--     insert/update that sets a non-mock mode, and forces mode back to 'mock'
--     when a wallet (re-)enters pending/rejected/verified through app roles,
--     so mock re-verification can never silently upgrade a wallet. Only
--     service_role / a direct database login (the FIN-01 caller distinction:
--     role GUC + session_user) can set production provenance today, which is
--     exactly the synthetic-fixture / owner-repair path. The real provider or
--     manual verification path is a 2.46 decision; when it lands it must
--     amend this trigger deliberately. Production verification stays
--     unavailable (wallet_capabilities unchanged in that respect).
--  2. Payable = status 'verified' AND verification_mode='production' AND
--     verified_at AND verification_reference present. Every money step
--     re-checks provenance server-side: withdrawal request, manual approve,
--     manual start-processing, manual settle (RPC asserts), plus insert
--     triggers on e_wallet_withdrawals, e_wallet_withdrawal_allocations,
--     e_wallet_manual_operations (approval/processing/settlement) and
--     work_payable_events payment rows tied to an allocation or carrying a
--     mock payload, so direct/bypass writes through application roles are
--     refused too. Internal service_role/direct-login fixture writes remain
--     possible by design (they already bypass RLS; see 00750).
--  3. Mock provider 'succeeded' can no longer write payment events at all.
--     Mock enrollment/verification/activation, processing, failure and
--     reversal simulation remain for synthetic testing; failure/cancel/
--     reversal of legacy mock withdrawals stay available as non-paying
--     unwind paths (reversal restores a balance, it does not pay out).
--  4. Manual settlement policy defaults OFF and the existing policy row is
--     switched off; finance must deliberately re-enable it once a production
--     verification path exists (2.46). Quarantine applies regardless.
--  5. Refused attempts raise a clear error and a server-log WARNING. An
--     audit_events insert cannot survive the refusal: it would roll back
--     with the raising transaction, so no fake audit row is attempted.
-- Existing mock-verified wallets and in-flight mock withdrawals are preserved
-- and flagged quarantined in wallet/queue read RPCs; they can be cancelled,
-- failed or reversed, never approved/started/settled/mock-succeeded.
-- Real money remains OFF; 2.46 is not started by this migration.

alter table public.e_wallets
  drop constraint if exists e_wallets_verification_mode_check;
alter table public.e_wallets
  add constraint e_wallets_verification_mode_check
    check(verification_mode in ('mock','production')),
  add constraint e_wallets_production_verification_reference_check
    check(verification_mode='mock' or verification_reference is not null);

-- Internal caller = service_role API role, or a direct database login with
-- no SET ROLE (same distinction as FIN-01 / 00750). Authenticated and anon
-- application callers, including inside SECURITY DEFINER RPCs, are not
-- internal: the role GUC keeps the caller's SET ROLE.
create function app_private.wallet_caller_is_internal() returns boolean
language sql stable security definer set search_path='' as $$
  select current_setting('role',true)='service_role'
      or (coalesce(current_setting('role',true),'none')='none'
          and session_user not in ('authenticator','anon','authenticated','service_role'))
$$;
revoke all on function app_private.wallet_caller_is_internal() from public,anon,authenticated,service_role;

create function app_private.e_wallet_payable(p_wallet uuid) returns boolean
language sql stable security definer set search_path='' as $$
  select exists(
    select 1 from public.e_wallets w
    where w.id=p_wallet and w.status='verified'
      and w.verification_mode='production'
      and w.verified_at is not null and w.verification_reference is not null)
$$;
revoke all on function app_private.e_wallet_payable(uuid) from public,anon,authenticated,service_role;

create function app_private.assert_e_wallet_payable(p_wallet uuid,p_step text) returns void
language plpgsql security definer set search_path='' as $$
declare mode text;
begin
  if app_private.e_wallet_payable(p_wallet) then return;end if;
  select verification_mode into mode from public.e_wallets where id=p_wallet;
  raise warning 'FIN-03 quarantine refusal: step=% wallet=% verification_mode=% actor=%',
    p_step,p_wallet,coalesce(mode,'absent'),auth.uid();
  raise exception 'Mock-verified e-wallet is quarantined: mock verification cannot move real ledger money (FIN-03); % refused until production wallet verification exists',p_step;
end;
$$;
revoke all on function app_private.assert_e_wallet_payable(uuid,text) from public,anon,authenticated,service_role;

-- Provenance cannot be minted or silently upgraded through application roles.
create function app_private.protect_e_wallet_verification_provenance()
returns trigger language plpgsql security definer set search_path='' as $$
begin
  if app_private.wallet_caller_is_internal() then return new;end if;
  if tg_op='INSERT' then
    if new.verification_mode<>'mock' then
      raise exception 'Wallet verification provenance cannot be set to production by application roles; production verification is unavailable (FIN-03)';
    end if;
    return new;
  end if;
  if new.verification_mode is distinct from old.verification_mode
     and new.verification_mode<>'mock' then
    raise exception 'Wallet verification provenance cannot be upgraded to production by application roles; production verification is unavailable (FIN-03)';
  end if;
  -- (Re-)entering pending/rejected/verified through app roles is a mock
  -- lifecycle transition: provenance resets to mock, never carries over.
  if new.status is distinct from old.status
     and new.status in ('pending','rejected','verified') then
    new.verification_mode:='mock';
  end if;
  return new;
end;
$$;
revoke all on function app_private.protect_e_wallet_verification_provenance() from public,anon,authenticated,service_role;
create trigger protect_e_wallet_verification_provenance
before insert or update on public.e_wallets
for each row execute function app_private.protect_e_wallet_verification_provenance();

-- Money-step insert guards (defense in depth behind the RPC asserts).
create function app_private.quarantine_mock_wallet_money_write()
returns trigger language plpgsql security definer set search_path='' as $$
declare wallet_id uuid;step text;
begin
  if app_private.wallet_caller_is_internal() then return new;end if;
  if tg_table_name='e_wallet_withdrawals' then
    wallet_id:=new.wallet_id;step:='withdrawal creation';
  elsif tg_table_name='e_wallet_withdrawal_allocations' then
    select w.wallet_id into wallet_id from public.e_wallet_withdrawals w where w.id=new.withdrawal_id;
    step:='payable allocation';
  elsif tg_table_name='e_wallet_manual_operations' then
    if new.operation_kind not in ('approval','processing','settlement') then return new;end if;
    select w.wallet_id into wallet_id from public.e_wallet_withdrawals w where w.id=new.withdrawal_id;
    step:='manual '||new.operation_kind;
  elsif tg_table_name='work_payable_events' then
    if new.kind<>'payment' then return new;end if;
    if coalesce(new.request_payload->>'mode','')='mock' then
      raise warning 'FIN-03 quarantine refusal: mock payment event actor=%',auth.uid();
      raise exception 'Mock-verified e-wallet is quarantined: mock verification cannot move real ledger money (FIN-03); mock payment event refused';
    end if;
    select w.wallet_id into wallet_id
    from public.e_wallet_withdrawal_allocations a
    join public.e_wallet_withdrawals w on w.id=a.withdrawal_id
    where a.payment_request_id=new.request_id
    order by a.created_at,a.id limit 1;
    if wallet_id is null then return new;end if;
    step:='allocation payment event';
  else
    return new;
  end if;
  perform app_private.assert_e_wallet_payable(wallet_id,step);
  return new;
end;
$$;
revoke all on function app_private.quarantine_mock_wallet_money_write() from public,anon,authenticated,service_role;
create trigger quarantine_mock_wallet_withdrawal
before insert on public.e_wallet_withdrawals
for each row execute function app_private.quarantine_mock_wallet_money_write();
create trigger quarantine_mock_wallet_allocation
before insert on public.e_wallet_withdrawal_allocations
for each row execute function app_private.quarantine_mock_wallet_money_write();
create trigger quarantine_mock_wallet_manual_operation
before insert on public.e_wallet_manual_operations
for each row execute function app_private.quarantine_mock_wallet_money_write();
create trigger quarantine_mock_wallet_payment_event
before insert on public.work_payable_events
for each row execute function app_private.quarantine_mock_wallet_money_write();

-- Manual settlement off by default and for the existing policy row until a
-- production verification path exists (2.46); finance can re-enable in UI.
alter table public.e_wallet_payout_policy
  alter column manual_settlement_enabled set default false;
update public.e_wallet_payout_policy
set manual_settlement_enabled=false,updated_at=now()
where id=1 and manual_settlement_enabled;
insert into public.audit_events(actor_id,subject_id,action,detail)
values(null,null,'e_wallet_mock_quarantine_enabled',jsonb_build_object(
  'migration','20261013000850','finding','FIN-03',
  'manual_settlement_enabled',false,'production_verification_available',false));

-- Capability surface: production verification remains unavailable; mock
-- state is explicitly quarantined.
create or replace function public.wallet_capabilities() returns jsonb
language plpgsql stable security definer set search_path='' as $$
begin
 if not app_private.is_active() then raise exception 'Active account required';end if;
 return jsonb_build_object(
  'sandbox_enabled',app_private.wallet_sandbox_enabled(),
  'enrollment_available',app_private.wallet_sandbox_enabled(),
  'production_verification_available',false,
  'verification_mode',case when app_private.wallet_sandbox_enabled() then 'mock' else 'unavailable' end,
  'mock_quarantine',true,
  'payable_verification_mode','production'
 );
end;
$$;
revoke all on function public.wallet_capabilities() from public,anon,authenticated;
grant execute on function public.wallet_capabilities() to authenticated;

-- RPC provenance asserts. Bodies are the current definitions (00930 manual
-- ops / request, 00750 mock provider in app_private (FIN-01 marker/heal preserved), 00920 my_e_wallets,
-- 00900 summary, 00930 read RPCs) with only the FIN-03 lines added; grants
-- are preserved by create-or-replace and re-asserted below where public.

create or replace function public.request_e_wallet_withdrawal(p_wallet uuid,p_amount numeric,p_pin text,p_request uuid)
returns uuid
language plpgsql
security definer
set search_path=''
as $$
declare
  wallet public.e_wallets;
  prior public.e_wallet_withdrawals;
  policy public.e_wallet_payout_policy;
  withdrawal_id uuid:=gen_random_uuid();
  remaining numeric(20,2);
  take_amount numeric(20,2);
  net numeric(30,2);
  paid numeric(30,2);
  allocated numeric(30,2);
  available numeric(30,2);
  requested_today numeric(30,2):=0;
  r record;
  provider_ref text;
  pin_result jsonb;
begin
  if not app_private.is_active() then raise exception 'Active account required';end if;
  if p_request is null then raise exception 'Request ID required';end if;

  perform 1 from public.accounts where id=auth.uid() for update;
  select * into policy from public.e_wallet_payout_policy where id=1;

  select * into prior from public.e_wallet_withdrawals where request_id=p_request;
  if found then
    if prior.user_id<>auth.uid() or prior.wallet_id<>p_wallet or prior.amount<>p_amount then raise exception 'Request ID reused with different withdrawal details';end if;
    return prior.id;
  end if;

  if p_amount is null or p_amount::text in ('NaN','Infinity','-Infinity') or round(p_amount,2)<>p_amount
     or p_amount<policy.minimum_withdrawal or p_amount>policy.maximum_withdrawal then
    raise exception 'Withdrawal amount is outside the configured payout limits';
  end if;

  select coalesce(sum(amount),0) into requested_today
  from public.e_wallet_withdrawals
  where user_id=auth.uid()
    and currency='PKR'
    and status not in ('failed','cancelled','reversed')
    and timezone('Asia/Karachi',requested_at)::date=timezone('Asia/Karachi',now())::date;
  if requested_today+p_amount>policy.daily_limit then raise exception 'Daily withdrawal limit exceeded';end if;

  select * into wallet from public.e_wallets where id=p_wallet and user_id=auth.uid() for update;
  if not found or wallet.status<>'verified' then raise exception 'Verified own e-wallet required';end if;
  if wallet.withdrawal_eligible_at is null or wallet.withdrawal_eligible_at>now() then raise exception 'Verified e-wallet is still in the withdrawal activation hold';end if;
  perform app_private.assert_e_wallet_payable(wallet.id,'withdrawal request');

  pin_result:=app_private.check_withdrawal_pin_attempt(auth.uid(),p_pin);
  if not coalesce((pin_result->>'ok')::boolean,false) then return null;end if;

  provider_ref:='POEM-'||upper(wallet.provider)||'-'||replace(withdrawal_id::text,'-','');
  insert into public.e_wallet_withdrawals(
    id,user_id,wallet_id,provider,account_title_snapshot,account_masked_snapshot,currency,amount,provider_reference,request_id
  ) values(
    withdrawal_id,auth.uid(),wallet.id,wallet.provider,wallet.account_title,app_private.mask_pk_wallet_number(wallet.account_number),'PKR',p_amount,provider_ref,p_request
  );

  remaining:=p_amount;
  for r in
    select u.id unit_id,u.created_at,u.work_date,w.id assignment_id,w.organization_id,w.survey_project_id project_id
    from public.work_payable_units u
    join public.work_assignments w on w.id=u.assignment_id
    where w.user_id=auth.uid() and u.eligible and u.status='approved' and upper(u.currency)='PKR'
    order by coalesce(u.work_date,(u.created_at at time zone 'UTC')::date),u.created_at,u.id
    for update of u
  loop
    select
      coalesce(sum(e.amount) filter(where e.kind in ('accrual','adjustment')),0),
      coalesce(sum(case when e.kind='payment' then e.amount when e.kind='payment_reversal' then -e.amount else 0 end),0)
    into net,paid from public.work_payable_events e where e.unit_id=r.unit_id;

    select coalesce(sum(a.amount),0) into allocated
    from public.e_wallet_withdrawal_allocations a
    join public.e_wallet_withdrawals wd on wd.id=a.withdrawal_id
    where a.unit_id=r.unit_id and wd.status in ('requested','approved','processing');

    available:=greatest(net-paid-allocated,0);
    if available<=0 then continue;end if;
    take_amount:=least(remaining,available);
    insert into public.e_wallet_withdrawal_allocations(withdrawal_id,unit_id,assignment_id,organization_id,project_id,currency,amount)
    values(withdrawal_id,r.unit_id,r.assignment_id,r.organization_id,r.project_id,'PKR',take_amount);
    remaining:=remaining-take_amount;
    exit when remaining=0;
  end loop;

  if remaining<>0 then raise exception 'Withdrawal exceeds currently available approved earnings';end if;

  insert into public.audit_events(actor_id,subject_id,action,detail)
  values(auth.uid(),auth.uid(),'e_wallet_withdrawal_requested',jsonb_build_object('withdrawal',withdrawal_id,'provider',wallet.provider,'amount',p_amount,'currency','PKR'));
  insert into public.notifications(user_id,title,body)
  values(auth.uid(),'Withdrawal requested','Your JazzCash/Easypaisa withdrawal request was created and its approved earnings are reserved for processing.');
  return withdrawal_id;
end;
$$;

create or replace function public.approve_manual_e_wallet_withdrawal(p_withdrawal uuid,p_version integer,p_note text,p_request uuid)
returns jsonb
language plpgsql
security definer
set search_path=''
as $$
declare w public.e_wallet_withdrawals;op public.e_wallet_manual_operations;policy public.e_wallet_payout_policy;note text:=trim(coalesce(p_note,''));
begin
  if not app_private.can_manage_finance() then raise exception 'POEM finance administration required';end if;
  if p_request is null or length(note) not between 3 and 1000 then raise exception 'Approval request and note required';end if;
  select * into policy from public.e_wallet_payout_policy where id=1;
  if not policy.manual_settlement_enabled then raise exception 'Manual e-wallet settlement is disabled';end if;
  select * into op from public.e_wallet_manual_operations where request_id=p_request;
  if found then
    if op.withdrawal_id<>p_withdrawal or op.operation_kind<>'approval' then raise exception 'Operation request ID reused with different details';end if;
    select * into w from public.e_wallet_withdrawals where id=p_withdrawal;
    return jsonb_build_object('withdrawal_id',w.id,'status',w.status,'idempotent',true);
  end if;
  select * into w from public.e_wallet_withdrawals where id=p_withdrawal for update;
  if not found then raise exception 'Withdrawal not found';end if;
  if w.version is distinct from p_version then raise exception 'Withdrawal changed; reload before approval';end if;
  if w.status<>'requested' then raise exception 'Only a requested withdrawal can be approved for manual settlement';end if;
  perform app_private.assert_e_wallet_payable(w.wallet_id,'manual approval');
  update public.e_wallet_withdrawals
  set status='approved',provider_mode='manual',approved_at=now(),approved_by=auth.uid(),approval_note=note,version=version+1
  where id=w.id returning * into w;
  insert into public.e_wallet_manual_operations(withdrawal_id,provider,operation_kind,request_id,note,actor_id,payload)
  values(w.id,w.provider,'approval',p_request,note,auth.uid(),jsonb_build_object('amount',w.amount,'currency',w.currency));
  insert into public.audit_events(actor_id,subject_id,action,detail)
  values(auth.uid(),w.user_id,'e_wallet_withdrawal_approved',jsonb_build_object('withdrawal',w.id,'provider',w.provider,'amount',w.amount,'mode','manual'));
  insert into public.notifications(user_id,title,body)
  values(w.user_id,'Withdrawal approved','Your e-wallet withdrawal was approved for manual provider processing.');
  return jsonb_build_object('withdrawal_id',w.id,'status',w.status,'idempotent',false);
end;
$$;

create or replace function public.start_manual_e_wallet_withdrawal(p_withdrawal uuid,p_version integer,p_request uuid)
returns jsonb
language plpgsql
security definer
set search_path=''
as $$
declare w public.e_wallet_withdrawals;op public.e_wallet_manual_operations;
begin
  if not app_private.can_manage_finance() then raise exception 'POEM finance administration required';end if;
  if p_request is null then raise exception 'Processing request ID required';end if;
  select * into op from public.e_wallet_manual_operations where request_id=p_request;
  if found then
    if op.withdrawal_id<>p_withdrawal or op.operation_kind<>'processing' then raise exception 'Operation request ID reused with different details';end if;
    select * into w from public.e_wallet_withdrawals where id=p_withdrawal;
    return jsonb_build_object('withdrawal_id',w.id,'status',w.status,'idempotent',true);
  end if;
  select * into w from public.e_wallet_withdrawals where id=p_withdrawal for update;
  if not found or w.provider_mode<>'manual' then raise exception 'Manual withdrawal required';end if;
  if w.version is distinct from p_version then raise exception 'Withdrawal changed; reload before processing';end if;
  if w.status<>'approved' then raise exception 'Only an approved manual withdrawal can enter processing';end if;
  perform app_private.assert_e_wallet_payable(w.wallet_id,'manual processing');
  update public.e_wallet_withdrawals
  set status='processing',processing_at=now(),processing_by=auth.uid(),version=version+1
  where id=w.id returning * into w;
  insert into public.e_wallet_manual_operations(withdrawal_id,provider,operation_kind,request_id,note,actor_id,payload)
  values(w.id,w.provider,'processing',p_request,'Manual provider processing started',auth.uid(),jsonb_build_object('amount',w.amount,'currency',w.currency));
  insert into public.audit_events(actor_id,subject_id,action,detail)
  values(auth.uid(),w.user_id,'e_wallet_withdrawal_processing',jsonb_build_object('withdrawal',w.id,'provider',w.provider,'mode','manual'));
  insert into public.notifications(user_id,title,body)
  values(w.user_id,'Withdrawal processing','Your approved e-wallet withdrawal is being processed manually by POEM.');
  return jsonb_build_object('withdrawal_id',w.id,'status',w.status,'idempotent',false);
end;
$$;

create or replace function public.settle_manual_e_wallet_withdrawal(
  p_withdrawal uuid,p_external_reference text,p_settled_on date,p_note text,p_request uuid
)
returns jsonb
language plpgsql
security definer
set search_path=''
as $$
declare
  w public.e_wallet_withdrawals;
  op public.e_wallet_manual_operations;
  policy public.e_wallet_payout_policy;
  a public.e_wallet_withdrawal_allocations;
  external_ref text:=trim(coalesce(p_external_reference,''));
  note text:=trim(coalesce(p_note,''));
  net numeric(30,2);paid numeric(30,2);event_id uuid;
begin
  if not app_private.can_manage_finance() then raise exception 'POEM finance administration required';end if;
  if p_request is null or length(external_ref) not between 5 and 160 or length(note) not between 3 and 1000 then raise exception 'External provider reference, settlement note and request ID required';end if;
  if p_settled_on is null or p_settled_on>(now() at time zone 'Asia/Karachi')::date then raise exception 'Valid settlement date required';end if;
  select * into op from public.e_wallet_manual_operations where request_id=p_request;
  if found then
    if op.withdrawal_id<>p_withdrawal or op.operation_kind<>'settlement' or lower(op.external_reference)<>lower(external_ref) then raise exception 'Operation request ID reused with different details';end if;
    select * into w from public.e_wallet_withdrawals where id=p_withdrawal;
    return jsonb_build_object('withdrawal_id',w.id,'status',w.status,'external_reference',external_ref,'idempotent',true);
  end if;
  select * into w from public.e_wallet_withdrawals where id=p_withdrawal for update;
  if not found or w.provider_mode<>'manual' then raise exception 'Manual withdrawal required';end if;
  if w.status<>'processing' then raise exception 'Only a processing manual withdrawal can be settled';end if;
  perform app_private.assert_e_wallet_payable(w.wallet_id,'manual settlement');
  select * into policy from public.e_wallet_payout_policy where id=1;
  if w.amount>=policy.dual_control_threshold and w.approved_by=auth.uid() then raise exception 'Dual control requires a different finance administrator to settle this withdrawal';end if;
  if exists(select 1 from public.e_wallet_manual_operations where provider=w.provider and lower(external_reference)=lower(external_ref)) then raise exception 'External provider reference is already recorded';end if;

  for a in select * from public.e_wallet_withdrawal_allocations where withdrawal_id=w.id order by created_at,id for update loop
    if a.payment_event_id is not null then continue;end if;
    select
      coalesce(sum(e.amount) filter(where e.kind in ('accrual','adjustment')),0),
      coalesce(sum(case when e.kind='payment' then e.amount when e.kind='payment_reversal' then -e.amount else 0 end),0)
    into net,paid from public.work_payable_events e where e.unit_id=a.unit_id;
    if net-paid<a.amount then raise exception 'Allocated payable balance changed before manual settlement';end if;
    insert into public.work_payable_events(
      unit_id,assignment_id,kind,amount,note,reference,occurred_on,actor_id,request_id,request_payload
    ) values(
      a.unit_id,a.assignment_id,'payment',a.amount,note,external_ref||':'||left(a.id::text,8),p_settled_on,auth.uid(),a.payment_request_id,
      jsonb_build_object('source','e_wallet_withdrawal','withdrawal_id',w.id,'allocation_id',a.id,'provider',w.provider,'mode','manual','external_reference',external_ref)
    ) returning id into event_id;
    update public.e_wallet_withdrawal_allocations set payment_event_id=event_id where id=a.id;
    update public.work_payable_units set version=version+1 where id=a.unit_id;
  end loop;

  update public.e_wallet_withdrawals
  set status='succeeded',settled_at=now(),settled_by=auth.uid(),failure_code=null,failure_message=null,version=version+1
  where id=w.id returning * into w;
  insert into public.e_wallet_manual_operations(withdrawal_id,provider,operation_kind,request_id,external_reference,note,actor_id,payload)
  values(w.id,w.provider,'settlement',p_request,external_ref,note,auth.uid(),jsonb_build_object('amount',w.amount,'currency',w.currency,'settled_on',p_settled_on));
  insert into public.audit_events(actor_id,subject_id,action,detail)
  values(auth.uid(),w.user_id,'e_wallet_manual_settlement',jsonb_build_object('withdrawal',w.id,'provider',w.provider,'amount',w.amount,'external_reference',external_ref));
  insert into public.notifications(user_id,title,body)
  values(w.user_id,'Withdrawal completed','Your JazzCash/Easypaisa withdrawal was recorded as paid by POEM. Check the settlement reference in withdrawal history.');
  return jsonb_build_object('withdrawal_id',w.id,'status',w.status,'external_reference',external_ref,'idempotent',false);
end;
$$;

create or replace function app_private.simulate_mock_e_wallet_provider(p_withdrawal uuid,p_outcome text,p_event_key uuid)
returns jsonb
language plpgsql
security definer
set search_path=''
as $$
declare
  w public.e_wallet_withdrawals;
  existing public.e_wallet_provider_events;
  outcome text:=lower(trim(coalesce(p_outcome,'')));
  a public.e_wallet_withdrawal_allocations;
  net numeric(30,2);
  paid numeric(30,2);
  event_id uuid;
  payload jsonb;
  existing_reversal public.work_payable_events;
begin
  if not app_private.is_admin() then raise exception 'POEM Admin mock-provider access required';end if;
  if p_event_key is null or outcome not in ('processing','succeeded','failed','reversed') then raise exception 'Valid mock provider outcome and event key required';end if;
  select * into w from public.e_wallet_withdrawals where id=p_withdrawal for update;
  if not found or w.provider_mode<>'mock' then raise exception 'Mock withdrawal required';end if;

  select * into existing from public.e_wallet_provider_events where provider=w.provider and event_key=p_event_key;
  if found then
    if existing.withdrawal_id<>w.id or existing.outcome<>outcome then raise exception 'Provider event key reused with different details';end if;
    return jsonb_build_object('withdrawal_id',w.id,'status',w.status,'provider_reference',w.provider_reference,'idempotent',true);
  end if;

  payload:=jsonb_build_object('mode','mock','withdrawal_id',w.id,'provider',w.provider,'amount',w.amount,'currency',w.currency,'outcome',outcome);

  if outcome='processing' then
    if w.status='processing' then null;
    elsif w.status='requested' then
      update public.e_wallet_withdrawals set status='processing',processing_at=now(),version=version+1 where id=w.id returning * into w;
    else raise exception 'Only a requested withdrawal can enter processing';end if;

  elsif outcome='failed' then
    if w.status='failed' then null;
    elsif w.status in ('requested','processing') then
      update public.e_wallet_withdrawals
      set status='failed',failure_code='MOCK_DECLINED',failure_message='Mock provider declined this sandbox withdrawal',failed_at=now(),version=version+1
      where id=w.id returning * into w;
      insert into public.notifications(user_id,title,body)
      values(w.user_id,'Withdrawal failed','The mock e-wallet provider declined this sandbox withdrawal. Reserved earnings are available again.');
    else raise exception 'Only a requested or processing withdrawal can fail';end if;

  elsif outcome='succeeded' then
    -- FIN-03: a mock provider outcome must never write real payable payment
    -- events / ledger entries. Exact idempotent replay above is the only
    -- success-shaped return, and it writes nothing.
    raise exception 'Mock provider settlement is quarantined: mock verification cannot move real ledger money (FIN-03)';
  elsif outcome='reversed' then
    if w.status='reversed' then null;
    elsif w.status='succeeded' then
      perform set_config('app.withdrawal_reversal_id',w.id::text,true);
      for a in select * from public.e_wallet_withdrawal_allocations where withdrawal_id=w.id order by created_at,id for update loop
        if a.payment_event_id is null then raise exception 'Withdrawal allocation has no payment event to reverse';end if;
        if a.reversal_event_id is not null then continue;end if;
        select * into existing_reversal from public.work_payable_events where reverses=a.payment_event_id;
        if found then
          if existing_reversal.kind<>'payment_reversal' or existing_reversal.unit_id<>a.unit_id
             or existing_reversal.assignment_id<>a.assignment_id or existing_reversal.amount<>a.amount then
            raise exception 'Existing reversal for withdrawal allocation does not match the allocation; manual reconciliation required';
          end if;
          update public.e_wallet_withdrawal_allocations set reversal_event_id=existing_reversal.id where id=a.id;
          continue;
        end if;
        insert into public.work_payable_events(
          unit_id,assignment_id,kind,amount,note,reverses,actor_id,request_id,request_payload
        ) values(
          a.unit_id,a.assignment_id,'payment_reversal',a.amount,'Mock e-wallet provider reversal',a.payment_event_id,auth.uid(),a.reversal_request_id,
          jsonb_build_object('source','e_wallet_withdrawal_reversal','withdrawal_id',w.id,'allocation_id',a.id,'provider',w.provider,'mode','mock')
        ) returning id into event_id;
        update public.e_wallet_withdrawal_allocations set reversal_event_id=event_id where id=a.id;
        update public.work_payable_units set version=version+1 where id=a.unit_id;
      end loop;
      perform set_config('app.withdrawal_reversal_id','',true);
      update public.e_wallet_withdrawals set status='reversed',reversed_at=now(),version=version+1 where id=w.id returning * into w;
      insert into public.notifications(user_id,title,body) values(w.user_id,'Withdrawal reversed','Your mock e-wallet withdrawal was reversed and the payable balance was restored.');
    else raise exception 'Only a succeeded withdrawal can be reversed';end if;
  end if;

  insert into public.e_wallet_provider_events(withdrawal_id,provider,event_key,outcome,payload)
  values(w.id,w.provider,p_event_key,outcome,payload);
  insert into public.audit_events(actor_id,subject_id,action,detail)
  values(auth.uid(),w.user_id,'e_wallet_mock_provider_event',jsonb_build_object('withdrawal',w.id,'provider',w.provider,'outcome',outcome,'event_key',p_event_key));

  return jsonb_build_object('withdrawal_id',w.id,'status',w.status,'provider_reference',w.provider_reference,'idempotent',false);
end;
$$;

create or replace function public.my_e_wallets()
returns jsonb
language plpgsql
stable
security definer
set search_path=''
as $$
declare rows_json jsonb;
begin
  if not app_private.is_active() then raise exception 'Active account required';end if;
  select coalesce(jsonb_agg(jsonb_build_object(
    'id',w.id,
    'provider',w.provider,
    'account_title',w.account_title,
    'account_masked',app_private.mask_pk_wallet_number(w.account_number),
    'status',w.status,
    'verification_mode',w.verification_mode,
    'is_default',w.is_default,
    'verified_at',w.verified_at,
    'withdrawal_eligible_at',w.withdrawal_eligible_at,
    'withdrawal_eligible',(w.status='verified' and w.verification_mode='production' and w.withdrawal_eligible_at is not null and w.withdrawal_eligible_at<=now()),
    'payable',(w.status='verified' and w.verification_mode='production' and w.verified_at is not null and w.verification_reference is not null),
    'quarantined',(w.verification_mode<>'production'),
    'version',w.version,
    'created_at',w.created_at,
    'updated_at',w.updated_at
  ) order by w.created_at,w.id),'[]'::jsonb)
  into rows_json
  from public.e_wallets w
  where w.user_id=auth.uid() and w.status<>'unlinked';
  return jsonb_build_object('rows',rows_json,'count',jsonb_array_length(rows_json),'max_wallets',2,'providers',jsonb_build_array('jazzcash','easypaisa'),'provider_mode','mock','activation_hold_hours',24);
end;
$$;

create or replace function public.my_withdrawal_summary(p_currency text default 'PKR')
returns jsonb
language plpgsql
stable
security definer
set search_path=''
as $$
declare totals jsonb;currency_code text:=upper(trim(coalesce(p_currency,'')));
begin
  if not app_private.is_active() then raise exception 'Active account required';end if;
  if currency_code<>'PKR' then raise exception 'JazzCash/Easypaisa sandbox withdrawals support PKR only';end if;
  totals:=app_private.my_withdrawable_totals(auth.uid(),currency_code);
  return totals||jsonb_build_object(
    'currency',currency_code,
    'verified_wallets',(select count(*)::int from public.e_wallets where user_id=auth.uid() and status='verified'),
    'payable_wallets',(select count(*)::int from public.e_wallets where user_id=auth.uid() and status='verified' and verification_mode='production' and verified_at is not null and verification_reference is not null),
    'quarantined_wallets',(select count(*)::int from public.e_wallets where user_id=auth.uid() and status='verified' and verification_mode<>'production'),
    'pin_configured',exists(select 1 from public.e_wallet_security where user_id=auth.uid()),
    'provider_mode','mock'
  );
end;
$$;

create or replace function public.my_e_wallet_withdrawals(p_before timestamptz default null,p_limit integer default 50)
returns jsonb
language plpgsql
stable
security definer
set search_path=''
as $$
declare rows_json jsonb;lim integer:=least(greatest(coalesce(p_limit,50),1),100);
begin
  if not app_private.is_active() then raise exception 'Active account required';end if;
  select coalesce(jsonb_agg(to_jsonb(x) order by x.requested_at desc,x.id desc),'[]'::jsonb)
  into rows_json
  from (
    select w.id,w.provider,w.account_title_snapshot,w.account_masked_snapshot,w.currency,w.amount::text amount,w.status,w.provider_mode,w.provider_reference,
           w.failure_code,w.failure_message,w.requested_at,w.approved_at,w.processing_at,w.settled_at,w.failed_at,w.reversed_at,w.cancelled_at,w.version,
           (select o.external_reference from public.e_wallet_manual_operations o where o.withdrawal_id=w.id and o.operation_kind='settlement' order by o.created_at desc,o.id desc limit 1) settlement_reference,
           (select o.external_reference from public.e_wallet_manual_operations o where o.withdrawal_id=w.id and o.operation_kind='reversal' order by o.created_at desc,o.id desc limit 1) reversal_reference,
           (select count(*)::int from public.e_wallet_withdrawal_allocations a where a.withdrawal_id=w.id) allocation_count,
           ew.verification_mode wallet_verification_mode,(ew.verification_mode<>'production') quarantined
    from public.e_wallet_withdrawals w
    join public.e_wallets ew on ew.id=w.wallet_id
    where w.user_id=auth.uid() and (p_before is null or w.requested_at<p_before)
    order by w.requested_at desc,w.id desc
    limit lim
  ) x;
  return jsonb_build_object('rows',rows_json,'count',jsonb_array_length(rows_json),'settlement_modes',jsonb_build_array('mock','manual'));
end;
$$;

create or replace function public.admin_e_wallet_operations_queue(p_status text default null,p_provider text default null,p_limit integer default 200)
returns jsonb
language plpgsql
stable
security definer
set search_path=''
as $$
declare rows_json jsonb;policy_json jsonb;lim integer:=least(greatest(coalesce(p_limit,200),1),500);status_filter text:=lower(trim(coalesce(p_status,'')));provider_filter text:=lower(trim(coalesce(p_provider,'')));
begin
  if not app_private.can_manage_finance() then raise exception 'POEM finance administration required';end if;
  if status_filter<>'' and status_filter not in ('requested','approved','processing','succeeded','failed','reversed','cancelled') then raise exception 'Valid withdrawal status filter required';end if;
  if provider_filter<>'' and provider_filter not in ('jazzcash','easypaisa') then raise exception 'Valid e-wallet provider filter required';end if;
  policy_json:=public.e_wallet_payout_policy();
  select coalesce(jsonb_agg(to_jsonb(x) order by x.requested_at,x.id),'[]'::jsonb) into rows_json
  from (
    select w.id,w.user_id,a.full_name user_name,w.provider,w.account_title_snapshot,w.account_masked_snapshot,w.amount::text amount,w.currency,
           w.status,w.provider_mode,w.provider_reference,w.requested_at,w.approved_at,w.approved_by,w.processing_at,w.processing_by,w.settled_at,w.settled_by,
           w.failed_at,w.failed_by,w.failure_code,w.failure_message,w.reversed_at,w.reversed_by,w.cancelled_at,w.version,
           (select count(*)::int from public.e_wallet_withdrawal_allocations al where al.withdrawal_id=w.id) allocation_count,
           (select o.external_reference from public.e_wallet_manual_operations o where o.withdrawal_id=w.id and o.operation_kind='settlement' order by o.created_at desc,o.id desc limit 1) settlement_reference,
           (select o.external_reference from public.e_wallet_manual_operations o where o.withdrawal_id=w.id and o.operation_kind='reversal' order by o.created_at desc,o.id desc limit 1) reversal_reference,
           ew.verification_mode wallet_verification_mode,(ew.verification_mode<>'production') quarantined
    from public.e_wallet_withdrawals w
    join public.accounts a on a.id=w.user_id
    join public.e_wallets ew on ew.id=w.wallet_id
    where (status_filter='' or w.status=status_filter)
      and (provider_filter='' or w.provider=provider_filter)
    order by w.requested_at,w.id
    limit lim
  ) x;
  return jsonb_build_object('rows',rows_json,'count',jsonb_array_length(rows_json),'policy',policy_json,'providers',jsonb_build_array('jazzcash','easypaisa'),'settlement_modes',jsonb_build_array('mock','manual'));
end;
$$;

revoke all on function public.request_e_wallet_withdrawal(uuid,numeric,text,uuid),
 public.approve_manual_e_wallet_withdrawal(uuid,integer,text,uuid),
 public.start_manual_e_wallet_withdrawal(uuid,integer,uuid),
 public.settle_manual_e_wallet_withdrawal(uuid,text,date,text,uuid),
 public.my_e_wallets(),public.my_withdrawal_summary(text),
 public.my_e_wallet_withdrawals(timestamptz,integer),
 public.admin_e_wallet_operations_queue(text,text,integer)
 from public,anon,authenticated;
grant execute on function public.request_e_wallet_withdrawal(uuid,numeric,text,uuid),
 public.approve_manual_e_wallet_withdrawal(uuid,integer,text,uuid),
 public.start_manual_e_wallet_withdrawal(uuid,integer,uuid),
 public.settle_manual_e_wallet_withdrawal(uuid,text,date,text,uuid),
 public.my_e_wallets(),public.my_withdrawal_summary(text),
 public.my_e_wallet_withdrawals(timestamptz,integer),
 public.admin_e_wallet_operations_queue(text,text,integer)
 to authenticated;
revoke all on function app_private.simulate_mock_e_wallet_provider(uuid,text,uuid)
 from public,anon,authenticated,service_role;
-- RPC execution owner must reach the private mock implementation (as 00540).
do $$
begin
  execute format('grant execute on function app_private.simulate_mock_e_wallet_provider(uuid,text,uuid) to %I',current_user);
end;$$;
