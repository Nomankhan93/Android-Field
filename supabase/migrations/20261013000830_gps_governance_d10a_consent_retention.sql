-- GPS governance package (D10a): exact-GPS capability gate + break-glass +
-- read audit, gps_attendance/survey consent wiring, survey/case coordinate
-- retention mechanism. Real GPS stays OFF; this builds governance before
-- activation. Retention scheduling is NOT enabled here and the 365-day GPS
-- retention period still awaits explicit owner confirmation (2.45 pending
-- decision) -- mechanism seeded consistent with attendance_gps_raw only.
--
-- D10a model: project manager exact only for own project; area focal exact
-- only inside assigned area; org admin exact only with an explicit,
-- expiring capability grant approved by a platform admin (default off);
-- platform roles (admin/super_admin/survey_manager) have NO standing exact
-- access -- break-glass only, reason required, time-boxed (max 4h), and
-- every exact read of another person's coordinates is audit-logged.
-- Oversight surfaces still return rows with coordinates/notes redacted
-- when exact access is absent. Worker peer isolation (R238-28) unchanged.

create table public.exact_gps_capability_grants (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id),
  user_id uuid not null references public.accounts(id),
  granted_by uuid not null references public.accounts(id),
  reason text not null check (length(trim(reason)) between 10 and 1000),
  expires_at timestamptz not null,
  revoked_by uuid references public.accounts(id),
  revoked_at timestamptz,
  revoke_reason text,
  created_at timestamptz not null default now(),
  check (expires_at > created_at),
  check ((revoked_at is null) = (revoked_by is null))
);
create index exact_gps_capability_active
  on public.exact_gps_capability_grants(organization_id,user_id,expires_at)
  where revoked_at is null;
alter table public.exact_gps_capability_grants enable row level security;
create policy exact_gps_capability_select on public.exact_gps_capability_grants
  for select to authenticated
  using (app_private.is_admin() or user_id = auth.uid()
    or app_private.ngo_admin(organization_id));
revoke all on public.exact_gps_capability_grants from public,anon,authenticated;
grant select on public.exact_gps_capability_grants to authenticated;
grant all on public.exact_gps_capability_grants to service_role;

create table public.exact_gps_break_glass_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.accounts(id),
  project_id uuid not null references public.survey_projects(id),
  organization_id uuid not null references public.organizations(id),
  reason text not null check (length(trim(reason)) between 10 and 1000),
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  check (expires_at > created_at and expires_at <= created_at + interval '4 hours')
);
create index exact_gps_break_glass_active
  on public.exact_gps_break_glass_sessions(user_id,project_id,expires_at desc);
alter table public.exact_gps_break_glass_sessions enable row level security;
create policy exact_gps_break_glass_select on public.exact_gps_break_glass_sessions
  for select to authenticated
  using (app_private.is_admin() or user_id = auth.uid());
revoke all on public.exact_gps_break_glass_sessions from public,anon,authenticated;
grant select on public.exact_gps_break_glass_sessions to authenticated;
grant all on public.exact_gps_break_glass_sessions to service_role;

create table public.exact_gps_read_audit (
  id bigint generated always as identity primary key,
  actor_id uuid not null references public.accounts(id),
  project_id uuid references public.survey_projects(id),
  organization_id uuid references public.organizations(id),
  surface text not null check (length(surface) between 1 and 100),
  access_level text not null check (access_level in
    ('project_manager','area_focal_person','org_capability','break_glass')),
  reason text,
  exact_row_count integer not null check (exact_row_count >= 0),
  created_at timestamptz not null default now()
);
create index exact_gps_read_audit_time on public.exact_gps_read_audit(created_at desc);
create index exact_gps_read_audit_actor on public.exact_gps_read_audit(actor_id,created_at desc);
alter table public.exact_gps_read_audit enable row level security;
create policy exact_gps_read_audit_select on public.exact_gps_read_audit
  for select to authenticated using (app_private.is_admin());
revoke all on public.exact_gps_read_audit from public,anon,authenticated;
grant select on public.exact_gps_read_audit to authenticated;
grant all on public.exact_gps_read_audit to service_role;
create trigger exact_gps_read_audit_append_only
  before update or delete on public.exact_gps_read_audit
  for each row execute function app_private.block_retention_mutation();

create function app_private.is_platform_gps_role() returns boolean
language sql stable security definer set search_path='' as $$
  select exists(select 1 from public.accounts where id=auth.uid()
    and status='active' and platform_role in ('super_admin','admin','survey_manager'));
$$;
create function app_private.has_exact_gps_capability(p_org uuid) returns boolean
language sql stable security definer set search_path='' as $$
  select app_private.ngo_admin(p_org) and exists(
    select 1 from public.exact_gps_capability_grants g
    where g.organization_id=p_org and g.user_id=auth.uid()
      and g.revoked_at is null and g.expires_at>now());
$$;
create function app_private.break_glass_reason(p_project uuid) returns text
language sql stable security definer set search_path='' as $$
  select s.reason from public.exact_gps_break_glass_sessions s
  where s.user_id=auth.uid() and s.project_id=p_project and s.expires_at>now()
  order by s.expires_at desc limit 1;
$$;
-- Exact-GPS access level for a project, or null. Project-manager staff,
-- capability-granted org admin, or active break-glass. Area focal is
-- geography-scoped and handled by callers via can_review_project_area.
create function app_private.exact_gps_access_level(p_project uuid) returns text
language sql stable security definer set search_path='' as $$
  select case
    when not app_private.is_active() then null
    when app_private.project_staff_active(p_project,'project_manager')
      then 'project_manager'
    when exists(select 1 from public.survey_projects p where p.id=p_project
      and app_private.has_exact_gps_capability(p.organization_id))
      then 'org_capability'
    when app_private.is_platform_gps_role()
      and app_private.break_glass_reason(p_project) is not null
      then 'break_glass'
    else null end;
$$;
create function app_private.can_read_exact_gps(p_project uuid) returns boolean
language sql stable security definer set search_path='' as $$
  select app_private.exact_gps_access_level(p_project) is not null;
$$;
create function app_private.log_exact_gps_read(
  p_project uuid,p_org uuid,p_surface text,p_level text,p_count integer,p_reason text default null
) returns void language plpgsql security definer set search_path='' as $$
begin
  if p_count is null or p_count<=0 or p_level is null then return; end if;
  insert into public.exact_gps_read_audit(actor_id,project_id,organization_id,surface,access_level,reason,exact_row_count)
  values(auth.uid(),p_project,p_org,p_surface,p_level,
    case when p_level='break_glass' then coalesce(p_reason,app_private.break_glass_reason(p_project)) else p_reason end,
    p_count);
end;$$;
revoke all on function app_private.is_platform_gps_role(),app_private.has_exact_gps_capability(uuid),
  app_private.break_glass_reason(uuid),app_private.exact_gps_access_level(uuid),
  app_private.can_read_exact_gps(uuid),app_private.log_exact_gps_read(uuid,uuid,text,text,integer,text)
  from public,anon,authenticated;

-- Consent state helpers (latest ledger event wins).
create function app_private.gps_consent_withdrawn(p_user uuid) returns boolean
language sql stable security definer set search_path='' as $$
  select coalesce((select event_type='withdrawn' from public.consent_ledger
    where subject_type='account' and subject_id=p_user and purpose='gps_attendance'
    order by created_at desc,id desc limit 1),false);
$$;
create function app_private.survey_consent_withdrawn(p_person uuid) returns boolean
language sql stable security definer set search_path='' as $$
  select p_person is not null and coalesce((select event_type='withdrawn'
    from public.consent_ledger
    where subject_type='beneficiary' and subject_id=p_person
      and purpose='survey_participation'
    order by created_at desc,id desc limit 1),false);
$$;
revoke all on function app_private.gps_consent_withdrawn(uuid),app_private.survey_consent_withdrawn(uuid)
  from public,anon,authenticated;

create function public.grant_exact_gps_capability(
  p_organization uuid,p_user uuid,p_reason text,p_days integer default 90
) returns jsonb language plpgsql security definer set search_path='' as $$
declare g public.exact_gps_capability_grants;
begin
  if not app_private.is_admin() then raise exception 'Platform admin required to grant exact-GPS capability'; end if;
  if length(trim(coalesce(p_reason,'')))<10 then raise exception 'Exact-GPS capability reason required (min 10 characters)'; end if;
  if p_days is null or p_days<1 or p_days>365 then raise exception 'Capability duration must be 1-365 days'; end if;
  if not exists(select 1 from public.organization_memberships m
      join public.organizations o on o.id=m.organization_id
      where m.organization_id=p_organization and m.user_id=p_user
        and m.role='ngo_admin' and m.status='active' and o.status='active') then
    raise exception 'Capability target must be an active NGO admin of the organization';
  end if;
  insert into public.exact_gps_capability_grants(organization_id,user_id,granted_by,reason,expires_at)
  values(p_organization,p_user,auth.uid(),trim(p_reason),now()+make_interval(days=>p_days))
  returning * into g;
  insert into public.audit_events(actor_id,subject_id,organization_id,action,detail)
  values(auth.uid(),p_user,p_organization,'exact_gps_capability_granted',
    jsonb_build_object('grant_id',g.id,'expires_at',g.expires_at,'reason',g.reason));
  return jsonb_build_object('id',g.id,'organization_id',g.organization_id,'user_id',g.user_id,'expires_at',g.expires_at);
end;$$;
create function public.revoke_exact_gps_capability(p_grant uuid,p_reason text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare g public.exact_gps_capability_grants;
begin
  if not app_private.is_admin() then raise exception 'Platform admin required to revoke exact-GPS capability'; end if;
  if length(trim(coalesce(p_reason,'')))<5 then raise exception 'Revoke reason required'; end if;
  update public.exact_gps_capability_grants
     set revoked_by=auth.uid(),revoked_at=now(),revoke_reason=trim(p_reason)
   where id=p_grant and revoked_at is null returning * into g;
  if not found then raise exception 'Active capability grant not found'; end if;
  insert into public.audit_events(actor_id,subject_id,organization_id,action,detail)
  values(auth.uid(),g.user_id,g.organization_id,'exact_gps_capability_revoked',
    jsonb_build_object('grant_id',g.id,'reason',trim(p_reason)));
  return jsonb_build_object('id',g.id,'revoked',true);
end;$$;
create function public.request_exact_gps_break_glass(
  p_project uuid,p_reason text,p_minutes integer default 60
) returns jsonb language plpgsql security definer set search_path='' as $$
declare p public.survey_projects;s public.exact_gps_break_glass_sessions;
begin
  if not app_private.is_platform_gps_role() then
    raise exception 'Break-glass exact-GPS access is limited to platform roles';
  end if;
  if length(trim(coalesce(p_reason,'')))<10 then
    raise exception 'Break-glass reason required (min 10 characters)';
  end if;
  if p_minutes is null or p_minutes<5 or p_minutes>240 then
    raise exception 'Break-glass duration must be 5-240 minutes';
  end if;
  select * into p from public.survey_projects where id=p_project;
  if not found then raise exception 'Project not found'; end if;
  insert into public.exact_gps_break_glass_sessions(user_id,project_id,organization_id,reason,expires_at)
  values(auth.uid(),p_project,p.organization_id,trim(p_reason),now()+make_interval(mins=>p_minutes))
  returning * into s;
  insert into public.audit_events(actor_id,organization_id,action,detail)
  values(auth.uid(),p.organization_id,'exact_gps_break_glass_opened',
    jsonb_build_object('session_id',s.id,'project_id',p_project,'expires_at',s.expires_at,'reason',s.reason));
  return jsonb_build_object('id',s.id,'project_id',p_project,'expires_at',s.expires_at,'access_level','break_glass');
end;$$;
create function public.exact_gps_access_status(p_project uuid)
returns jsonb language plpgsql stable security definer set search_path='' as $$
declare p public.survey_projects;level_name text;
begin
  if not app_private.is_active() then raise exception 'Active account required'; end if;
  select * into p from public.survey_projects where id=p_project;
  if not found then raise exception 'Project not found'; end if;
  if not (app_private.can_read_project(p_project) or app_private.is_platform_gps_role()
      or app_private.ngo_admin(p.organization_id)) then
    raise exception 'Project access required';
  end if;
  level_name:=app_private.exact_gps_access_level(p_project);
  return jsonb_build_object(
    'project_id',p_project,'organization_id',p.organization_id,
    'exact_gps',level_name is not null,'access_level',level_name,
    'can_break_glass',app_private.is_platform_gps_role(),
    'break_glass_expires_at',(select max(expires_at) from public.exact_gps_break_glass_sessions
      where user_id=auth.uid() and project_id=p_project and expires_at>now()),
    'capability_expires_at',(select max(expires_at) from public.exact_gps_capability_grants
      where user_id=auth.uid() and organization_id=p.organization_id
        and revoked_at is null and expires_at>now()),
    'gps_consent_withdrawn',app_private.gps_consent_withdrawn(auth.uid()));
end;$$;
revoke all on function public.grant_exact_gps_capability(uuid,uuid,text,integer),
  public.revoke_exact_gps_capability(uuid,text),
  public.request_exact_gps_break_glass(uuid,text,integer),
  public.exact_gps_access_status(uuid) from public,anon;
grant execute on function public.grant_exact_gps_capability(uuid,uuid,text,integer),
  public.revoke_exact_gps_capability(uuid,text),
  public.request_exact_gps_break_glass(uuid,text,integer),
  public.exact_gps_access_status(uuid) to authenticated;

-- Legacy bulk map RPC (5,000 rows/call, no UI caller) is superseded by
-- field_operations_map_page: revoke authenticated execution entirely.
revoke all on function public.field_operations_map(uuid,date,date,uuid,uuid,integer)
  from public,anon,authenticated;
grant execute on function public.field_operations_map(uuid,date,date,uuid,uuid,integer)
  to service_role;

-- Direct location-table reads: own rows, or D10a exact access to the
-- project. Map/attendance RPCs (security definer) apply the same gate.
-- RLS policy helper must be executable by authenticated (boolean only).
grant execute on function app_private.can_read_exact_gps(uuid) to authenticated;
drop policy assignment_session_location_read on public.assignment_session_locations;
create policy assignment_session_location_read on public.assignment_session_locations
for select to authenticated using(exists(
  select 1 from public.assignment_work_sessions s
  where s.id=session_id
    and (s.worker_id=auth.uid() or app_private.can_read_exact_gps(s.project_id))
));

create or replace function app_private.attendance_insert_location(
  p_session uuid,p_event text,p_lat numeric,p_lng numeric,p_accuracy numeric,p_permission text,p_note text,p_captured timestamptz,p_request uuid,p_policy text,p_max_accuracy numeric
) returns uuid language plpgsql security definer set search_path='' as $$
declare result uuid;quality text;note_value text:=trim(coalesce(p_note,''));
  worker uuid;consent_withdrawn boolean:=false;
begin
  if p_request is null then raise exception 'Location request ID required';end if;
  -- gps_attendance consent wiring: a withdrawn worker is never required to
  -- provide location and coordinates are never stored for them, whatever
  -- the project policy or client sends. Attendance proceeds on alternative
  -- evidence (workday note + reviewer decision).
  select worker_id into worker from public.assignment_work_sessions where id=p_session;
  consent_withdrawn:=worker is not null and app_private.gps_consent_withdrawn(worker);
  if consent_withdrawn then
    p_lat:=null;p_lng:=null;p_accuracy:=null;p_permission:='not_requested';
    if note_value='' then note_value:='GPS consent withdrawn'; end if;
    p_policy:='not_required';
  end if;
  if p_permission not in ('granted','denied','unavailable','not_requested') then raise exception 'Valid location permission state required';end if;
  if p_permission='granted' then
    if p_lat is null or p_lng is null or p_accuracy is null or p_lat not between -90 and 90 or p_lng not between -180 and 180 or p_accuracy not between 0 and 100000 then raise exception 'Valid location coordinates and accuracy required';end if;
  elsif p_lat is not null or p_lng is not null or p_accuracy is not null then
    raise exception 'Coordinates require granted location permission';
  end if;
  if p_policy='required' and p_permission<>'granted' then raise exception 'Location permission is required by this project';end if;
  if p_policy='preferred' and p_permission<>'granted' and length(note_value) not between 2 and 500 then raise exception 'Explain why preferred location evidence is unavailable';end if;
  if length(note_value)>500 then raise exception 'Location note is too long';end if;
  quality:=app_private.attendance_location_quality(p_policy,p_accuracy,p_permission,p_max_accuracy);
  insert into public.assignment_session_locations(session_id,event_type,latitude,longitude,accuracy_m,permission_state,quality,note,captured_at,request_id)
  values(p_session,p_event,p_lat,p_lng,p_accuracy,p_permission,quality,note_value,p_captured,p_request)
  returning id into result;
  return result;
end;
$$;


create or replace function public.project_attendance_policy(p_project uuid)
returns jsonb language plpgsql stable security definer set search_path='' as $$
declare p public.project_attendance_policies;
begin
  if not app_private.can_read_attendance_project(p_project) then raise exception 'Project attendance access required';end if;
  select * into p from public.project_attendance_policies where project_id=p_project;
  if not found then raise exception 'Project attendance policy missing';end if;
  return jsonb_build_object(
    'project_id',p.project_id,'timezone',p.timezone,'location_policy',p.location_policy,
    'max_accuracy_m',p.max_accuracy_m,'updated_at',p.updated_at,
    'can_manage',app_private.can_manage_attendance_project(p_project),
    'gps_consent_withdrawn',app_private.gps_consent_withdrawn(auth.uid()),
    'effective_location_policy',case when app_private.gps_consent_withdrawn(auth.uid())
      then 'not_required' else p.location_policy end
  );
end;
$$;


create or replace function public.attendance_workspace(
  p_project uuid default null,p_from date default current_date-30,p_to date default current_date,
  p_status text default null,p_page integer default 0
) returns jsonb language plpgsql security definer set search_path='' as $$
declare rows_json jsonb;summary jsonb;total integer;can_manage boolean:=false;can_oversee boolean:=false;
exact_level text;exact_rows integer:=0;org_id uuid;
begin
  if auth.uid() is null or not app_private.is_active() then raise exception 'Active account required';end if;
  if p_from is null or p_to is null or p_to<p_from or p_to-p_from>366 then raise exception 'Attendance range must be between 1 and 367 days';end if;
  if p_page is null or p_page not between 0 and 100000 then raise exception 'Valid page required';end if;
  if p_status is not null and p_status not in ('open','submitted','approved','correction_required','rejected','voided') then raise exception 'Valid attendance status required';end if;
  if p_project is not null then
    if not app_private.can_read_attendance_project(p_project) then raise exception 'Project attendance access required';end if;
    can_manage:=app_private.can_manage_attendance_project(p_project);
    can_oversee:=can_manage or app_private.can_manage_surveys();
    exact_level:=app_private.exact_gps_access_level(p_project);
    select organization_id into org_id from public.survey_projects where id=p_project;
  end if;

  select count(*)::integer into total
  from public.assignment_work_sessions s
  where (p_project is null and s.worker_id=auth.uid() or p_project is not null and s.project_id=p_project and (can_oversee or s.worker_id=auth.uid()))
    and s.work_date between p_from and p_to
    and (p_status is null or s.status=p_status);

  select jsonb_build_object(
    'open',count(*) filter(where s.status='open'),
    'submitted',count(*) filter(where s.status='submitted'),
    'approved',count(*) filter(where s.status='approved'),
    'correction_required',count(*) filter(where s.status='correction_required'),
    'rejected',count(*) filter(where s.status='rejected')
  ) into summary
  from public.assignment_work_sessions s
  where (p_project is null and s.worker_id=auth.uid() or p_project is not null and s.project_id=p_project and (can_oversee or s.worker_id=auth.uid()))
    and s.work_date between p_from and p_to;

  select coalesce(jsonb_agg(to_jsonb(x) order by x.work_date desc,x.check_in_captured_at desc,x.id),'[]'::jsonb) into rows_json from (
    select s.id,s.assignment_id,s.project_id,s.organization_id,s.worker_id,s.work_date,s.timezone,s.location_policy_snapshot,s.max_accuracy_m_snapshot,
      s.check_in_captured_at,s.check_in_received_at,s.check_out_captured_at,s.check_out_received_at,s.effective_check_in_at,s.effective_check_out_at,
      s.status,s.worker_note,s.submitted_at,s.reviewed_by,s.reviewed_at,s.review_note,s.payable_unit_id,s.version,s.created_at,s.updated_at,
      w.volunteer_name,w.organization_name,w.project_title,w.work_mode,w.compensation_type,w.currency,w.rate,w.start_date as assignment_start_date,w.end_date as assignment_end_date,
      case when s.effective_check_out_at is null then null else greatest(0,floor(extract(epoch from (s.effective_check_out_at-s.effective_check_in_at))/60)::integer) end duration_minutes,
      case when s.worker_id=auth.uid() or (exact_level is not null and not app_private.gps_consent_withdrawn(s.worker_id)) then ci.latitude end check_in_latitude,
      case when s.worker_id=auth.uid() or (exact_level is not null and not app_private.gps_consent_withdrawn(s.worker_id)) then ci.longitude end check_in_longitude,
      case when s.worker_id=auth.uid() or (exact_level is not null and not app_private.gps_consent_withdrawn(s.worker_id)) then ci.accuracy_m end check_in_accuracy_m,
      ci.permission_state check_in_permission_state,ci.quality check_in_quality,
      case when s.worker_id=auth.uid() or (exact_level is not null and not app_private.gps_consent_withdrawn(s.worker_id)) then ci.note end check_in_location_note,
      case when s.worker_id=auth.uid() or (exact_level is not null and not app_private.gps_consent_withdrawn(s.worker_id)) then co.latitude end check_out_latitude,
      case when s.worker_id=auth.uid() or (exact_level is not null and not app_private.gps_consent_withdrawn(s.worker_id)) then co.longitude end check_out_longitude,
      case when s.worker_id=auth.uid() or (exact_level is not null and not app_private.gps_consent_withdrawn(s.worker_id)) then co.accuracy_m end check_out_accuracy_m,
      co.permission_state check_out_permission_state,co.quality check_out_quality,
      case when s.worker_id=auth.uid() or (exact_level is not null and not app_private.gps_consent_withdrawn(s.worker_id)) then co.note end check_out_location_note
    from public.assignment_work_sessions s
    join public.work_assignments w on w.id=s.assignment_id
    left join public.assignment_session_locations ci on ci.session_id=s.id and ci.event_type='check_in'
    left join public.assignment_session_locations co on co.session_id=s.id and co.event_type='check_out'
    where (p_project is null and s.worker_id=auth.uid() or p_project is not null and s.project_id=p_project and (can_oversee or s.worker_id=auth.uid()))
      and s.work_date between p_from and p_to
      and (p_status is null or s.status=p_status)
    order by s.work_date desc,s.check_in_captured_at desc,s.id
    limit 50 offset p_page*50
  ) x;
  if p_project is not null and exact_level is not null then
    select count(*)::integer into exact_rows from jsonb_array_elements(rows_json) r
     where (r->>'worker_id')::uuid<>auth.uid()
       and (r->>'check_in_latitude' is not null or r->>'check_out_latitude' is not null);
    perform app_private.log_exact_gps_read(p_project,org_id,'attendance_workspace',exact_level,exact_rows);
  end if;
  return jsonb_build_object('rows',rows_json,'count',total,'summary',coalesce(summary,'{}'::jsonb),'can_manage',can_manage,'page',p_page,'from',p_from,'to',p_to,
    'exact_gps',exact_level is not null,'exact_gps_access_level',exact_level);
end;
$$;

create or replace function public.attendance_session_detail(p_session uuid)
returns jsonb language plpgsql security definer set search_path='' as $$
declare result jsonb;sess public.assignment_work_sessions;exact_level text;exact_ok boolean;
begin
  if auth.uid() is null or not app_private.is_active() then raise exception 'Active account required'; end if;
  select * into sess from public.assignment_work_sessions where id=p_session;
  exact_level:=case when sess.id is null then null else app_private.exact_gps_access_level(sess.project_id) end;
  exact_ok:=sess.id is not null and (sess.worker_id=auth.uid()
    or (exact_level is not null and not app_private.gps_consent_withdrawn(sess.worker_id)));
  select to_jsonb(x) into result from (
    select s.id,s.assignment_id,s.project_id,s.organization_id,s.worker_id,s.work_date,s.timezone,s.location_policy_snapshot,s.max_accuracy_m_snapshot,
      s.check_in_captured_at,s.check_in_received_at,s.check_out_captured_at,s.check_out_received_at,s.effective_check_in_at,s.effective_check_out_at,
      s.status,s.worker_note,s.submitted_at,s.reviewed_by,s.reviewed_at,s.review_note,s.payable_unit_id,s.version,s.created_at,s.updated_at,
      w.volunteer_name,w.organization_name,w.project_title,w.work_mode,w.compensation_type,w.currency,w.rate,w.start_date as assignment_start_date,w.end_date as assignment_end_date,
      case when s.effective_check_out_at is null then null else greatest(0,floor(extract(epoch from (s.effective_check_out_at-s.effective_check_in_at))/60)::integer) end duration_minutes,
      case when exact_ok then ci.latitude end check_in_latitude,case when exact_ok then ci.longitude end check_in_longitude,
      case when exact_ok then ci.accuracy_m end check_in_accuracy_m,ci.permission_state check_in_permission_state,ci.quality check_in_quality,
      case when exact_ok then ci.note end check_in_location_note,
      case when exact_ok then co.latitude end check_out_latitude,case when exact_ok then co.longitude end check_out_longitude,
      case when exact_ok then co.accuracy_m end check_out_accuracy_m,co.permission_state check_out_permission_state,co.quality check_out_quality,
      case when exact_ok then co.note end check_out_location_note
    from public.assignment_work_sessions s
    join public.work_assignments w on w.id=s.assignment_id
    left join public.assignment_session_locations ci on ci.session_id=s.id and ci.event_type='check_in'
    left join public.assignment_session_locations co on co.session_id=s.id and co.event_type='check_out'
    where s.id=p_session and app_private.can_read_attendance_assignment(s.assignment_id)
  ) x;
  if result is not null and exact_ok and sess.worker_id<>auth.uid()
     and (result->>'check_in_latitude' is not null or result->>'check_out_latitude' is not null) then
    perform app_private.log_exact_gps_read(sess.project_id,sess.organization_id,'attendance_session_detail',exact_level,1);
  end if;
  return result;
end;$$;


create or replace function public.field_operations_map_page(
  p_project uuid default null,
  p_from date default null,
  p_to date default null,
  p_worker uuid default null,
  p_geography uuid default null,
  p_status text default null,
  p_quality text default null,
  p_layers text[] default null,
  p_review_only boolean default false,
  p_cursor_at timestamptz default null,
  p_cursor_id text default null,
  p_page_size integer default 150
) returns jsonb
language plpgsql security definer set search_path='' as $$
declare
  viewer uuid:=auth.uid();
  from_date date:=coalesce(p_from,current_date-30);
  to_date date:=coalesce(p_to,current_date);
  page_size integer:=least(greatest(coalesce(p_page_size,150),1),500);
  role_name text:='personal';
  result jsonb;
  exact_level text;
  exact_rows integer:=0;
  org_id uuid;
begin
  if not app_private.is_active() then raise exception 'Active account required';end if;
  if from_date>to_date or to_date-from_date>366 then raise exception 'Map date range must be between 1 and 367 days';end if;
  if (p_cursor_at is null) <> (p_cursor_id is null) then raise exception 'Map cursor time and id must be supplied together';end if;
  if p_quality is not null and p_quality not in ('within_assigned_area','outside_assigned_area','poor_accuracy','location_unavailable','unable_to_determine') then
    raise exception 'Unsupported map quality filter';
  end if;
  if p_layers is not null and exists(
    select 1 from unnest(p_layers) x where x not in ('survey','attendance_check_in','attendance_check_out','case_follow_up')
  ) then raise exception 'Unsupported map layer filter';end if;

  if p_project is not null then
    if app_private.can_manage_project(p_project) then role_name:='manager';
    elsif app_private.project_staff_active(p_project,'area_focal_person') then role_name:='area_focal_person';
    elsif exists(select 1 from public.work_assignments w where w.survey_project_id=p_project and w.user_id=viewer and w.status='active')
       or exists(select 1 from public.survey_assignments s where s.project_id=p_project and s.user_id=viewer and s.active) then role_name:='field_worker';
    else raise exception 'Project field map access required';end if;
  end if;
  if p_project is not null then
    exact_level:=app_private.exact_gps_access_level(p_project);
    select organization_id into org_id from public.survey_projects where id=p_project;
  end if;
  if p_project is null and p_worker is not null and p_worker<>viewer then raise exception 'Personal field map can only show your own evidence';end if;
  if p_project is not null and role_name='field_worker' and p_worker is not null and p_worker<>viewer then raise exception 'Field Worker project map can only show your own evidence';end if;

  with survey_base as (
    select ('survey:'||r.id::text||':'||(q->>'id')) evidence_id,'survey'::text layer,r.id source_id,'response'::text source_kind,r.id source_context_id,
      p.id project_id,p.title project_title,p.organization_id,r.collector_id worker_id,r.person_id person_id,a.full_name worker_name,r.collection_geography_id geography_id,g.name geography_name,r.status source_status,
      q->>'label' source_label,
      case when jsonb_typeof(r.answers->(q->>'id'))='object' and jsonb_typeof((r.answers->(q->>'id'))->'latitude')='number' then ((r.answers->(q->>'id'))->>'latitude')::numeric end latitude,
      case when jsonb_typeof(r.answers->(q->>'id'))='object' and jsonb_typeof((r.answers->(q->>'id'))->'longitude')='number' then ((r.answers->(q->>'id'))->>'longitude')::numeric end longitude,
      case when jsonb_typeof(r.answers->(q->>'id'))='object' and jsonb_typeof((r.answers->(q->>'id'))->'accuracy')='number' then ((r.answers->(q->>'id'))->>'accuracy')::numeric end accuracy_m,
      coalesce(app_private.try_timestamptz((r.answers->(q->>'id'))->>'captured_at'),r.updated_at) captured_at,
      r.updated_at received_at,
      case when jsonb_typeof(r.answers->(q->>'id'))='object' then nullif((r.answers->(q->>'id'))->>'unavailable_reason','') end note
    from public.survey_responses r join public.survey_projects p on p.id=r.project_id join public.survey_templates t on t.id=p.template_id
    cross join lateral jsonb_array_elements(t.questions) q
    join public.accounts a on a.id=r.collector_id left join public.geographies g on g.id=r.collection_geography_id
    where q->>'type'='gps'
      and (p_project is null or p.id=p_project)
      and coalesce(app_private.try_timestamptz((r.answers->(q->>'id'))->>'captured_at'),r.updated_at)::date between from_date and to_date
      and ((p_project is null and r.collector_id=viewer) or (p_project is not null and app_private.map_evidence_allowed(p.id,r.collection_geography_id,r.collector_id)))
  ), attendance_base as (
    select ('attendance:'||l.id::text) evidence_id,case l.event_type when 'check_in' then 'attendance_check_in' else 'attendance_check_out' end layer,l.id source_id,
      'attendance'::text source_kind,w.id source_context_id,w.survey_project_id project_id,p.title project_title,p.organization_id,w.user_id worker_id,null::uuid person_id,a.full_name worker_name,
      w.collection_geography_id geography_id,g.name geography_name,s.status source_status,
      case l.event_type when 'check_in' then 'Attendance check-in' else 'Attendance check-out' end source_label,l.latitude,l.longitude,l.accuracy_m,l.captured_at,l.received_at,l.note
    from public.assignment_session_locations l join public.assignment_work_sessions s on s.id=l.session_id join public.work_assignments w on w.id=s.assignment_id
    join public.survey_projects p on p.id=w.survey_project_id join public.accounts a on a.id=w.user_id left join public.geographies g on g.id=w.collection_geography_id
    where (p_project is null or p.id=p_project) and l.captured_at::date between from_date and to_date
      and ((p_project is null and w.user_id=viewer) or (p_project is not null and app_private.map_evidence_allowed(p.id,w.collection_geography_id,w.user_id)))
  ), followup_base as (
    select ('followup:'||f.id::text) evidence_id,'case_follow_up'::text layer,f.id source_id,'case'::text source_kind,c.id source_context_id,
      f.project_id,p.title project_title,f.organization_id,coalesce(f.location_recorded_by,f.completed_by,f.updated_by) worker_id,null::uuid person_id,a.full_name worker_name,
      c.geography_id geography_id,g.name geography_name,f.status source_status,
      'CASE-'||c.case_no::text||' · '||replace(f.followup_type,'_',' ') source_label,f.location_latitude latitude,f.location_longitude longitude,f.location_accuracy_m accuracy_m,
      coalesce(f.location_captured_at,f.completed_at,f.updated_at) captured_at,coalesce(f.location_received_at,f.updated_at) received_at,f.location_note note
    from public.beneficiary_case_followups f join public.beneficiary_cases c on c.id=f.case_id join public.survey_projects p on p.id=f.project_id
    join public.accounts a on a.id=coalesce(f.location_recorded_by,f.completed_by,f.updated_by) left join public.geographies g on g.id=c.geography_id
    where f.followup_type in ('field_visit','office_visit') and (f.location_permission_state is not null or f.status='completed')
      and (p_project is null or f.project_id=p_project) and coalesce(f.location_captured_at,f.completed_at,f.updated_at)::date between from_date and to_date
      and (
        (p_project is null and coalesce(f.location_recorded_by,f.completed_by,f.updated_by)=viewer)
        or (p_project is not null and (
          app_private.can_manage_project(f.project_id)
          or (app_private.project_staff_active(f.project_id,'area_focal_person') and app_private.can_review_project_area(f.project_id,c.geography_id))
          or (coalesce(f.location_recorded_by,f.completed_by,f.updated_by)=viewer and (f.location_recorded_by=viewer or app_private.case_delegate_active(c.id,viewer)))
        ))
      )
  ), base as (
    select * from survey_base union all select * from attendance_base union all select * from followup_base
  ), classified as (
    select b.*,
      (case
        when b.layer='survey' and app_private.survey_consent_withdrawn(b.person_id) then false
        when b.worker_id=viewer then true
        when b.layer in ('attendance_check_in','attendance_check_out')
             and app_private.gps_consent_withdrawn(b.worker_id) then false
        when exact_level is not null then true
        when app_private.project_staff_active(b.project_id,'area_focal_person')
             and app_private.can_review_project_area(b.project_id,b.geography_id) then true
        else false end) exact_visible,
      app_private.location_quality(b.geography_id,b.latitude,b.longitude,b.accuracy_m,
        coalesce((select ap.max_accuracy_m from public.project_attendance_policies ap where ap.project_id=b.project_id),100)) quality,
      case
        when b.layer='survey' then array_remove(array[
          case when b.latitude is not null and not exists(
            select 1 from public.assignment_work_sessions s join public.work_assignments w on w.id=s.assignment_id
            where w.survey_project_id=b.project_id and w.user_id=b.worker_id and s.status in ('open','submitted','correction_required','approved')
              and b.captured_at between s.effective_check_in_at and coalesce(s.effective_check_out_at,now())
          ) then 'survey_outside_attendance_window' end
        ],null)::text[]
        when b.layer in ('attendance_check_in','attendance_check_out') and not exists(
          select 1 from survey_base sr where sr.project_id=b.project_id and sr.worker_id=b.worker_id and sr.captured_at::date=b.captured_at::date and sr.latitude is not null
        ) then array['attendance_without_field_activity']::text[]
        else '{}'::text[] end warning_codes
    from base b
  ), filtered as (
    select c.*,
      (c.quality<>'within_assigned_area' or cardinality(c.warning_codes)>0) review_required,
      case
        when c.source_kind='response' then app_private.can_read_project(c.project_id) and (c.worker_id=viewer or app_private.can_review_project_area(c.project_id,c.geography_id))
        when c.source_kind='attendance' then c.worker_id=viewer or app_private.can_manage_attendance_project(c.project_id)
        when c.source_kind='case' then app_private.can_manage_project(c.project_id) or app_private.case_delegate_active(c.source_context_id,viewer)
        else false
      end source_openable
    from classified c
    where (p_worker is null or c.worker_id=p_worker)
      and (p_geography is null or app_private.geo_contains(p_geography,c.geography_id))
      and (p_status is null or c.source_status=p_status)
      and (p_quality is null or c.quality=p_quality)
      and (p_layers is null or c.layer=any(p_layers))
      and (not coalesce(p_review_only,false) or c.quality<>'within_assigned_area' or cardinality(c.warning_codes)>0)
  ), cursor_rows as (
    select * from filtered f
    where p_cursor_at is null or (f.captured_at,f.evidence_id) < (p_cursor_at,p_cursor_id)
    order by captured_at desc,evidence_id desc
    limit page_size+1
  ), page_rows as (
    select * from cursor_rows order by captured_at desc,evidence_id desc limit page_size
  ), page_tail as (
    select captured_at,evidence_id from page_rows order by captured_at asc,evidence_id asc limit 1
  ), boundary_ids as (
    select distinct geography_id from page_rows where geography_id is not null
    union select p.geography_id from public.survey_projects p where p.id=p_project
  ), visible_boundaries as (
    select b.geography_id,g.name,g.kind,b.geometry,b.source_note,b.source_version,b.updated_at
    from public.geography_boundaries b join public.geographies g on g.id=b.geography_id join boundary_ids x on x.geography_id=b.geography_id
    where app_private.valid_boundary_geojson(b.geometry)
  )
  select jsonb_build_object(
    'scope',jsonb_build_object('project_id',p_project,'role',role_name,'from',from_date,'to',to_date,'personal',p_project is null,'exact_gps',p_project is null or exact_level is not null or role_name='area_focal_person','exact_gps_access_level',case when role_name='area_focal_person' and exact_level is null then 'area_focal_person' else exact_level end),
    'rows',coalesce((select jsonb_agg(jsonb_build_object(
      'id',evidence_id,'layer',layer,'source_id',source_id,'source_kind',source_kind,'source_context_id',source_context_id,'source_openable',source_openable,'source_label',source_label,
      'project_id',project_id,'project_title',project_title,'organization_id',organization_id,'worker_id',worker_id,'worker_name',worker_name,
      'geography_id',geography_id,'geography_name',geography_name,'status',source_status,'latitude',case when exact_visible then latitude end,'longitude',case when exact_visible then longitude end,'accuracy_m',case when exact_visible then accuracy_m end,
      'captured_at',captured_at,'received_at',received_at,'note',case when exact_visible then note end,'quality',quality,'warning_codes',to_jsonb(warning_codes),'review_required',review_required
    ) order by captured_at desc,evidence_id desc) from page_rows),'[]'::jsonb),
    'boundaries',coalesce((select jsonb_agg(jsonb_build_object('geography_id',geography_id,'name',name,'kind',kind,'geometry',geometry,'source_note',source_note,'source_version',source_version,'updated_at',updated_at) order by kind,name) from visible_boundaries),'[]'::jsonb),
    'summary',jsonb_build_object(
      'matched_total',(select count(*) from filtered),'plottable',(select count(*) from filtered where latitude is not null and longitude is not null),
      'within_assigned_area',(select count(*) from filtered where quality='within_assigned_area'),
      'outside_assigned_area',(select count(*) from filtered where quality='outside_assigned_area'),
      'poor_accuracy',(select count(*) from filtered where quality='poor_accuracy'),
      'location_unavailable',(select count(*) from filtered where quality='location_unavailable'),
      'unable_to_determine',(select count(*) from filtered where quality='unable_to_determine'),
      'needs_review',(select count(*) from filtered where review_required),
      'returned_count',(select count(*) from page_rows)
    ),
    'pagination',jsonb_build_object(
      'page_size',page_size,'returned',(select count(*) from page_rows),'has_more',(select count(*) from cursor_rows)>page_size,
      'next_cursor',case when (select count(*) from cursor_rows)>page_size then (select jsonb_build_object('captured_at',captured_at,'id',evidence_id) from page_tail) else null end
    ),
    'facets',jsonb_build_object(
      'workers',coalesce((select jsonb_agg(jsonb_build_object('id',worker_id,'name',worker_name) order by worker_name,worker_id) from (select distinct worker_id,worker_name from classified) w),'[]'::jsonb),
      'geographies',coalesce((select jsonb_agg(jsonb_build_object('id',geography_id,'name',geography_name) order by geography_name,geography_id) from (select distinct geography_id,geography_name from classified where geography_id is not null) g),'[]'::jsonb),
      'statuses',coalesce((select jsonb_agg(source_status order by source_status) from (select distinct source_status from classified where source_status is not null) s),'[]'::jsonb)
    ),
    'generated_at',now()
  ) into result;
  if p_project is not null then
    select count(*)::integer into exact_rows from jsonb_array_elements(result->'rows') r
     where (r->>'worker_id')::uuid<>viewer and r->>'latitude' is not null;
    perform app_private.log_exact_gps_read(p_project,org_id,'field_operations_map_page',
      case when exact_level is not null then exact_level
           when role_name='area_focal_person' then 'area_focal_person' end,exact_rows);
  end if;
  return result;
end;$$;



-- Survey/case coordinate retention mechanism (365d, consistent with
-- attendance_gps_raw). NOT scheduled; activation awaits owner confirmation
-- of the GPS retention period. Dry-run default preserved.
alter table public.beneficiary_case_followups
  add column location_coordinates_redacted_at timestamptz;
alter table public.retention_policies drop constraint retention_policies_data_class_check;
alter table public.retention_policies add constraint retention_policies_data_class_check
  check (data_class in ('identity_documents','consent_records','attendance_gps_raw',
    'survey_gps_raw','case_gps_raw','finance'));
alter table public.retention_deletion_proofs drop constraint retention_deletion_proofs_data_class_check;
alter table public.retention_deletion_proofs add constraint retention_deletion_proofs_data_class_check
  check (data_class in ('identity_documents','consent_records','attendance_gps_raw',
    'survey_gps_raw','case_gps_raw','finance'));
insert into public.retention_policies(data_class,description,retention_days,automated) values
  ('survey_gps_raw','Survey GPS answer coordinates nulled after 365 days; response and aggregate preserved. Scheduling awaits owner GPS-retention confirmation.',365,true),
  ('case_gps_raw','Case follow-up visit coordinates nulled after 365 days; follow-up record preserved. Scheduling awaits owner GPS-retention confirmation.',365,true)
on conflict (data_class) do nothing;
create or replace function app_private.retention_enforce(
  p_dry_run boolean, p_batch_limit integer, p_now timestamptz
) returns jsonb language plpgsql security definer set search_path='' as $$
declare
  v_run uuid := gen_random_uuid();
  v_actor text := coalesce(auth.uid()::text, 'service_role');
  v_ids uuid[];
  v_big_ids bigint[];
  v_identity integer := 0;
  v_gps integer := 0;
  v_consent integer := 0;
  v_survey_gps integer := 0;
  v_case_gps integer := 0;
  v_resp record;
begin
  if p_batch_limit is null or p_batch_limit < 1 or p_batch_limit > 5000 then
    raise exception 'batch limit must be between 1 and 5000';
  end if;

  -- Identity documents: decision (reviewed_at) older than 90 days.
  select coalesce(array_agg(id), '{}') into v_ids from (
    select d.id from public.volunteer_documents d
     where d.kind = 'identity' and d.state in ('ready','quarantined')
       and d.review_status in ('accepted','rejected')
       and d.reviewed_at is not null
       and d.reviewed_at < p_now - interval '90 days'
       and not exists (
         select 1 from public.legal_holds h where h.released_at is null and (
           h.scope_type = 'global'
           or (h.scope_type = 'account' and h.scope_id = d.user_id)
           or (h.scope_type = 'document' and h.scope_id = d.id)))
     order by d.reviewed_at limit p_batch_limit
  ) s;
  v_identity := coalesce(array_length(v_ids, 1), 0);
  if not p_dry_run and v_identity > 0 then
    update public.volunteer_documents
       set state = 'deleting', file_name = '[retention-deleted]',
           review_note = '', version = version + 1
     where id = any(v_ids);
  end if;
  insert into public.retention_deletion_proofs
    (run_id, data_class, action, record_count, record_ids_hash, dry_run, executed_by)
  values (v_run, 'identity_documents', 'mark_deleting_scrub_metadata', v_identity,
    md5(coalesce((select string_agg(x::text, ',' order by x) from unnest(v_ids) x), '')),
    p_dry_run, v_actor);

  -- Attendance/GPS raw coordinates older than 12 months: null the raw
  -- coordinates, preserve the session row and aggregate quality/permission.
  select coalesce(array_agg(id), '{}') into v_ids from (
    select l.id from public.assignment_session_locations l
      join public.assignment_work_sessions s on s.id = l.session_id
     where l.latitude is not null and l.coordinates_redacted_at is null
       and l.captured_at < p_now - interval '12 months'
       and not exists (
         select 1 from public.legal_holds h where h.released_at is null and (
           h.scope_type = 'global'
           or (h.scope_type = 'account' and h.scope_id = s.worker_id)
           or (h.scope_type = 'organization' and h.scope_id = s.organization_id)
           or (h.scope_type = 'attendance_session' and h.scope_id = s.id)))
     order by l.captured_at limit p_batch_limit
  ) s;
  v_gps := coalesce(array_length(v_ids, 1), 0);
  if not p_dry_run and v_gps > 0 then
    update public.assignment_session_locations
       set latitude = null, longitude = null, accuracy_m = null, note = '',
           coordinates_redacted_at = p_now
     where id = any(v_ids);
  end if;
  insert into public.retention_deletion_proofs
    (run_id, data_class, action, record_count, record_ids_hash, dry_run, executed_by)
  values (v_run, 'attendance_gps_raw', 'null_raw_coordinates', v_gps,
    md5(coalesce((select string_agg(x::text, ',' order by x) from unnest(v_ids) x), '')),
    p_dry_run, v_actor);

  -- Consent records: whole subject+purpose history eligible 1 year after
  -- its latest event is a withdrawal. Active consent is never deleted.
  select coalesce(array_agg(id), '{}') into v_big_ids from (
    select c.id from public.consent_ledger c
     where exists (
       select 1 from (
         select distinct on (subject_type, subject_id, purpose)
                subject_type, subject_id, purpose, event_type, created_at
           from public.consent_ledger
          order by subject_type, subject_id, purpose, created_at desc, id desc
       ) latest
        where latest.subject_type = c.subject_type
          and latest.subject_id = c.subject_id
          and latest.purpose = c.purpose
          and latest.event_type = 'withdrawn'
          and latest.created_at < p_now - interval '1 year')
       and not exists (
         select 1 from public.legal_holds h where h.released_at is null and (
           h.scope_type = 'global'
           or (h.scope_type = 'consent_subject' and h.scope_id = c.subject_id)
           or (h.scope_type = 'account' and c.subject_type = 'account' and h.scope_id = c.subject_id)
           or (h.scope_type = 'organization' and c.organization_id is not null and h.scope_id = c.organization_id)))
     order by c.created_at limit p_batch_limit
  ) s;
  v_consent := coalesce(array_length(v_big_ids, 1), 0);
  if not p_dry_run and v_consent > 0 then
    perform set_config('app.retention_job', 'on', true);
    delete from public.consent_ledger where id = any(v_big_ids);
    perform set_config('app.retention_job', 'off', true);
  end if;
  insert into public.retention_deletion_proofs
    (run_id, data_class, action, record_count, record_ids_hash, dry_run, executed_by)
  values (v_run, 'consent_records', 'delete_aged_withdrawn_history', v_consent,
    md5(coalesce((select string_agg(x::text, ',' order by x) from unnest(v_big_ids) x), '')),
    p_dry_run, v_actor);

  -- Survey GPS answers older than 365 days: null raw coordinates inside
  -- the answers JSONB, preserve response/aggregate. Legal holds respected.
  select coalesce(array_agg(id), '{}') into v_ids from (
    select r.id from public.survey_responses r join public.survey_projects sp on sp.id=r.project_id
     where exists (select 1 from jsonb_each(r.answers) e
        where jsonb_typeof(e.value)='object'
          and jsonb_typeof(e.value->'latitude')='number'
          and coalesce(app_private.try_timestamptz(e.value->>'captured_at'),r.updated_at)
              < p_now - interval '365 days')
       and not exists (
         select 1 from public.legal_holds h where h.released_at is null and (
           h.scope_type = 'global'
           or (h.scope_type = 'organization' and h.scope_id = sp.organization_id)
           or (h.scope_type = 'consent_subject' and h.scope_id = r.person_id)))
     order by r.updated_at limit p_batch_limit
  ) s;
  v_survey_gps := coalesce(array_length(v_ids, 1), 0);
  if not p_dry_run and v_survey_gps > 0 then
    -- Revision snapshots carry full answers; scrub their GPS too or the
    -- redaction is cosmetic. (Append-only guard does not cover revisions.)
    update public.survey_response_revisions rv set snapshot = jsonb_set(rv.snapshot,'{answers}',(
      select coalesce(jsonb_object_agg(e.key,
        case when jsonb_typeof(e.value)='object' and jsonb_typeof(e.value->'latitude')='number'
             then (e.value - 'latitude' - 'longitude' - 'accuracy' - 'unavailable_reason')
                  || jsonb_build_object('latitude',null,'longitude',null,'accuracy',null,
                       'coordinates_redacted_at',p_now)
             else e.value end),'{}'::jsonb)
      from jsonb_each(coalesce(rv.snapshot->'answers','{}'::jsonb)) e))
    where rv.response_id = any(v_ids);
    for v_resp in select id,answers,updated_at from public.survey_responses where id=any(v_ids) loop
      update public.survey_responses set version=version+1, answers = (
        select coalesce(jsonb_object_agg(e.key,
          case when jsonb_typeof(e.value)='object'
                and jsonb_typeof(e.value->'latitude')='number'
                and coalesce(app_private.try_timestamptz(e.value->>'captured_at'),v_resp.updated_at)
                    < p_now - interval '365 days'
               then (e.value - 'latitude' - 'longitude' - 'accuracy' - 'unavailable_reason')
                    || jsonb_build_object('latitude',null,'longitude',null,'accuracy',null,
                         'coordinates_redacted_at',p_now)
               else e.value end),'{}'::jsonb)
        from jsonb_each(v_resp.answers) e)
      where id=v_resp.id;
    end loop;
  end if;
  insert into public.retention_deletion_proofs
    (run_id, data_class, action, record_count, record_ids_hash, dry_run, executed_by)
  values (v_run, 'survey_gps_raw', 'null_raw_coordinates', v_survey_gps,
    md5(coalesce((select string_agg(x::text, ',' order by x) from unnest(v_ids) x), '')),
    p_dry_run, v_actor);

  -- Case follow-up visit coordinates older than 365 days.
  select coalesce(array_agg(id), '{}') into v_ids from (
    select f.id from public.beneficiary_case_followups f
     where f.location_latitude is not null
       and f.location_coordinates_redacted_at is null
       and coalesce(f.location_captured_at,f.completed_at,f.updated_at)
           < p_now - interval '365 days'
       and not exists (
         select 1 from public.legal_holds h where h.released_at is null and (
           h.scope_type = 'global'
           or (h.scope_type = 'organization' and h.scope_id = f.organization_id)))
     order by f.updated_at limit p_batch_limit
  ) s;
  v_case_gps := coalesce(array_length(v_ids, 1), 0);
  if not p_dry_run and v_case_gps > 0 then
    update public.beneficiary_case_followup_revisions rv
       set snapshot = rv.snapshot || jsonb_build_object(
         'location_latitude',null,'location_longitude',null,'location_accuracy_m',null,
         'location_note',null,'location_coordinates_redacted_at',p_now)
     where rv.followup_id = any(v_ids);
    update public.beneficiary_case_followups
       set location_latitude=null,location_longitude=null,location_accuracy_m=null,
           location_note=null,location_coordinates_redacted_at=p_now,
           version=version+1,last_reason='GPS retention redaction (365 days)'
     where id = any(v_ids);
  end if;
  insert into public.retention_deletion_proofs
    (run_id, data_class, action, record_count, record_ids_hash, dry_run, executed_by)
  values (v_run, 'case_gps_raw', 'null_raw_coordinates', v_case_gps,
    md5(coalesce((select string_agg(x::text, ',' order by x) from unnest(v_ids) x), '')),
    p_dry_run, v_actor);

  -- Finance: no automated deletion (accounting law). Proof row records that
  -- the class was considered and deliberately untouched.
  insert into public.retention_deletion_proofs
    (run_id, data_class, action, record_count, record_ids_hash, dry_run, executed_by)
  values (v_run, 'finance', 'no_automated_deletion', 0, md5(''), p_dry_run, v_actor);

  return jsonb_build_object(
    'run_id', v_run, 'dry_run', p_dry_run, 'batch_limit', p_batch_limit,
    'identity_documents', v_identity, 'attendance_gps_raw', v_gps,
    'consent_records', v_consent, 'survey_gps_raw', v_survey_gps,
    'case_gps_raw', v_case_gps, 'finance', 0);
end;
$$;


-- Retention/service-role updates have no auth.uid(); revision actor falls
-- back to the collector instead of failing the not-null constraint.
create or replace function app_private.capture_survey_revision() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  insert into public.survey_response_revisions(response_id,version,snapshot,actor_id)
  values(new.id,new.version,to_jsonb(new),coalesce(auth.uid(),new.collector_id));
  return new;
end;$$;

create or replace function app_private.capture_beneficiary_case_followup_revision()
returns trigger language plpgsql security definer set search_path='' as $$
begin
  insert into public.beneficiary_case_followup_revisions(followup_id,version,snapshot,reason,actor_id)
  values(new.id,new.version,to_jsonb(new),new.last_reason,
    coalesce(auth.uid(),new.updated_by,new.created_by));
  return new;
end;
$$;
