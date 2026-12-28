-- Identity + operating-areas enforcement (organizations/projects audit
-- HIGH 1+2, owner decision 2026-12-27).
--
-- A. Operating areas become an enforcement consumer, and whole-country
--    ancestry works downstream: the country node (PKREF-PK, seeded 00810 as
--    a standalone root) now contains provinces/divisions/districts/etc. in
--    geo_contains/profile_in_area, so a whole-country project can have
--    district collection/focal areas and area recruitment. Project
--    creation (draft save, draft publish, direct create), focal areas and
--    survey collection scope must lie within the organization's declared
--    operating areas (whole-area coverage: whole Sindh covers a Sindh
--    district; a district organization cannot run a whole-division
--    project). Enforcement is on create/update only: legacy rows are never
--    deleted or rewritten; organization_area_compliance() flags them.
--    An organization with NO declared operating areas (legacy/staff-created
--    before structured areas) is flagged non-compliant rather than silently
--    blocked, but once areas are declared they cannot be cleared back to
--    zero to bypass enforcement. Application-approved organizations always
--    declare at least one area.
--
-- B. Organization identity: normalized name and registration number are
--    unique among active/pending organizations (case/space/punctuation
--    insensitive), checked at application submit, application approval,
--    staff create/edit and identity-change approval, with partial unique
--    indexes created when legacy data is already clean (legacy duplicates
--    are flagged, never auto-merged, and do not brick this migration).
--    Post-approval name/registration changes by ngo_admin/ngo_manager no
--    longer apply silently: settings save refuses them and they go through
--    organization_identity_change_requests for platform re-verification
--    (audit-logged). Platform admin/super_admin may still correct identity
--    directly, duplicate-checked and audit-logged with old/new values.
--    ngo_manager can no longer create an active organization or flip
--    status through save_organization, bypassing application review;
--    creation routes through the Partner NGO application/approval flow.
--
-- No Auth, scheduling, GPS or money changes. Real GPS/ID/money stay OFF.

-- ---------------------------------------------------------------------------
-- Normalization + duplicate-identity guard
-- ---------------------------------------------------------------------------
create function app_private.normalize_org_name(p_value text) returns text
language sql immutable set search_path='' as $$
 select regexp_replace(lower(trim(coalesce(p_value,''))),'\s+',' ','g')
$$;
create function app_private.normalize_registration_number(p_value text) returns text
language sql immutable set search_path='' as $$
 select regexp_replace(upper(coalesce(p_value,'')),'[^A-Z0-9]','','g')
$$;
revoke all on function app_private.normalize_org_name(text),app_private.normalize_registration_number(text) from public,anon,authenticated;

-- Serialize identity claims on the normalized keys, then refuse duplicates
-- among active/pending organizations (excluding p_exclude_org itself).
create function app_private.assert_org_identity_available(p_name text,p_registration text,p_exclude_org uuid default null)
returns void language plpgsql security definer set search_path='' as $$
declare n text:=app_private.normalize_org_name(p_name); r text:=app_private.normalize_registration_number(p_registration);
begin
 perform pg_advisory_xact_lock(hashtext('org-identity-name:'||n));
 if r<>'' then perform pg_advisory_xact_lock(hashtext('org-identity-registration:'||r)); end if;
 if n<>'' and exists(select 1 from public.organizations o
   where o.status in ('active','pending')
     and (p_exclude_org is null or o.id<>p_exclude_org)
     and app_private.normalize_org_name(o.name)=n) then
  raise exception 'An active or pending organization with this name already exists. Duplicate organization names are not allowed; check the existing organization or use its exact registered name only through that organization.';
 end if;
 if r<>'' and exists(select 1 from public.organizations o
   where o.status in ('active','pending')
     and (p_exclude_org is null or o.id<>p_exclude_org)
     and app_private.normalize_registration_number(o.registration_number)=r) then
  raise exception 'An active or pending organization with this registration number already exists. Duplicate registration numbers are not allowed.';
 end if;
end;$$;
revoke all on function app_private.assert_org_identity_available(text,text,uuid) from public,anon,authenticated;

-- Partial unique indexes when legacy data permits; legacy duplicates are
-- flagged by organization_identity_conflicts/compliance review instead of
-- failing the whole migration (and the owner's db push) on old rows.
do $$
begin
 if not exists(select 1 from public.organizations
   where status in ('active','pending') and app_private.normalize_org_name(name)<>''
   group by app_private.normalize_org_name(name) having count(*)>1) then
  create unique index if not exists organizations_identity_name_unique
    on public.organizations(app_private.normalize_org_name(name))
    where status in ('active','pending');
 else
  raise notice 'Legacy duplicate organization names exist; unique name index not created. Resolve duplicates, then create organizations_identity_name_unique.';
 end if;
 if not exists(select 1 from public.organizations
   where status in ('active','pending') and app_private.normalize_registration_number(registration_number)<>''
   group by app_private.normalize_registration_number(registration_number) having count(*)>1) then
  create unique index if not exists organizations_identity_registration_unique
    on public.organizations(app_private.normalize_registration_number(registration_number))
    where status in ('active','pending')
      and app_private.normalize_registration_number(registration_number)<>'';
 else
  raise notice 'Legacy duplicate organization registration numbers exist; unique registration index not created. Resolve duplicates, then create organizations_identity_registration_unique.';
 end if;
end $$;

-- UI pre-check (warning before submit/save). Returns booleans/counts only;
-- the server checks above remain the authority.
create function public.organization_identity_conflicts(p_name text,p_registration text,p_exclude_org uuid default null)
returns jsonb language plpgsql stable security definer set search_path='' as $$
declare n text:=app_private.normalize_org_name(p_name); r text:=app_private.normalize_registration_number(p_registration);
begin
 if not app_private.is_active() then raise exception 'Active account required'; end if;
 return jsonb_build_object(
  'name_conflict', n<>'' and exists(select 1 from public.organizations o where o.status in ('active','pending') and (p_exclude_org is null or o.id<>p_exclude_org) and app_private.normalize_org_name(o.name)=n),
  'registration_conflict', r<>'' and exists(select 1 from public.organizations o where o.status in ('active','pending') and (p_exclude_org is null or o.id<>p_exclude_org) and app_private.normalize_registration_number(o.registration_number)=r),
  'submitted_application_conflict',
    (n<>'' and exists(select 1 from public.partner_ngo_applications a where a.status='submitted' and app_private.normalize_org_name(a.organization_name)=n))
    or (r<>'' and exists(select 1 from public.partner_ngo_applications a where a.status='submitted' and app_private.normalize_registration_number(a.registration_number)=r))
 );
end;$$;
revoke all on function public.organization_identity_conflicts(text,text,uuid) from public,anon,authenticated;
grant execute on function public.organization_identity_conflicts(text,text,uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Whole-country ancestry: country contains the province-rooted hierarchy
-- ---------------------------------------------------------------------------
create or replace function app_private.geo_contains(root uuid,candidate uuid)
returns boolean language sql stable security definer set search_path='' as $$
 select root is not null and candidate is not null and (
  exists(
    with recursive areas(id) as (
      select root
      union all
      select g.id from public.geographies g join areas a on g.parent_id=a.id
    )
    select 1 from areas where id=candidate
  )
  or (
    -- The country node is a standalone root (00810), not the parent of
    -- provinces, so descendant recursion alone never reaches a province.
    -- A country area covers itself (above) and every geography that is not
    -- under a different country node: country -> province -> division ->
    -- district -> taluka -> narrower.
    exists(select 1 from public.geographies r where r.id=root and r.kind='country')
    and exists(select 1 from public.geographies c where c.id=candidate and c.kind<>'country')
    and not exists(
      with recursive up(id,parent_id,kind) as (
        select id,parent_id,kind from public.geographies where id=candidate
        union all
        select g.id,g.parent_id,g.kind from public.geographies g join up u on g.id=u.parent_id
      )
      select 1 from up where kind='country' and id<>root
    )
  )
 );
$$;

create or replace function app_private.profile_in_area(p_user uuid,p_area uuid) returns boolean
language sql stable security definer set search_path='' as $$
 select p_area is not null and app_private.geo_active(p_area) and exists(
  select 1 from public.volunteer_profiles v
  where v.user_id=p_user and v.geography_id is not null
    and app_private.geo_active(v.geography_id)
    and app_private.geo_contains(p_area,v.geography_id)
 );
$$;

-- ---------------------------------------------------------------------------
-- Operating-area coverage guard
-- ---------------------------------------------------------------------------
create function app_private.org_area_covers(p_org uuid,p_geography uuid) returns boolean
language sql stable security definer set search_path='' as $$
 select p_geography is not null and exists(
  select 1 from public.organization_areas oa
  where oa.organization_id=p_org and app_private.geo_contains(oa.geography_id,p_geography)
 );
$$;
revoke all on function app_private.org_area_covers(uuid,uuid) from public,anon,authenticated;
grant execute on function app_private.org_area_covers(uuid,uuid) to authenticated;

create function app_private.assert_geography_within_org_areas(p_org uuid,p_geography uuid,p_what text)
returns void language plpgsql security definer set search_path='' as $$
begin
 if p_geography is null then return; end if;
 -- Legacy/staff organizations with no declared structured areas are flagged
 -- by organization_area_compliance() instead of being silently blocked here;
 -- once any area is declared, coverage is enforced (and areas cannot be
 -- cleared back to zero, see save_ngo_operations below).
 if not exists(select 1 from public.organization_areas where organization_id=p_org) then return; end if;
 if not app_private.org_area_covers(p_org,p_geography) then
  raise exception '% is outside this organization''s declared operating areas. Choose an area covered by the organization''s operating areas, or update the operating areas first (whole country/province/division areas cover everything inside them).',p_what;
 end if;
end;$$;
revoke all on function app_private.assert_geography_within_org_areas(uuid,uuid,text) from public,anon,authenticated;

-- Legacy-violation flagging (read-only; nothing is deleted or rewritten).
create function public.organization_area_compliance(p_org uuid)
returns jsonb language plpgsql stable security definer set search_path='' as $$
declare declared integer;
begin
 if not (app_private.org_settings_access(p_org) or app_private.can_manage_surveys()) then
  raise exception 'Organization settings or survey management permission required';
 end if;
 select count(*) into declared from public.organization_areas where organization_id=p_org;
 return jsonb_build_object(
  'organization_id',p_org,
  'declared_operating_areas',declared,
  'no_declared_operating_areas',declared=0,
  'projects_outside_operating_areas',coalesce((
    select jsonb_agg(jsonb_build_object('project_id',p.id,'title',p.title,'geography_id',p.geography_id,'status',p.status) order by p.created_at)
    from public.survey_projects p
    where p.organization_id=p_org and declared>0 and not app_private.org_area_covers(p_org,p.geography_id)
  ),'[]'::jsonb),
  'focal_areas_outside_operating_areas',coalesce((
    select jsonb_agg(jsonb_build_object('assignment_id',s.id,'project_id',s.project_id,'geography_id',a.geography_id) order by s.created_at)
    from public.project_staff_assignments s
    join public.survey_projects p on p.id=s.project_id
    join public.project_staff_areas a on a.assignment_id=s.id
    where p.organization_id=p_org and s.status='active' and declared>0
      and not app_private.org_area_covers(p_org,a.geography_id)
  ),'[]'::jsonb),
  'collection_areas_outside_operating_areas',coalesce((
    select jsonb_agg(jsonb_build_object('project_id',sa.project_id,'user_id',sa.user_id,'geography_id',sa.collection_geography_id) order by sa.project_id)
    from public.survey_assignments sa
    join public.survey_projects p on p.id=sa.project_id
    where p.organization_id=p_org and sa.active and declared>0
      and not app_private.org_area_covers(p_org,sa.collection_geography_id)
  ),'[]'::jsonb)
 );
end;$$;
revoke all on function public.organization_area_compliance(uuid) from public,anon,authenticated;
grant execute on function public.organization_area_compliance(uuid) to authenticated;

-- Declared areas cannot be cleared to zero (that would bypass enforcement).
create or replace function public.save_ngo_operations(p_org uuid,p_areas uuid[],p_programs text[],p_version integer) returns void language plpgsql security definer set search_path='' as $$
 declare v integer; label text;
 begin
 if not app_private.org_settings_access(p_org) then raise exception 'NGO management permission required'; end if;
 if p_areas is null or p_programs is null or cardinality(p_areas)>100 or cardinality(p_programs)>50 then raise exception 'Maximum 100 areas and 50 programs'; end if;
 select operations_version into v from public.organizations where id=p_org for update;
 if not found then raise exception 'Organization not found'; end if;
 if v is distinct from p_version then raise exception 'Operations changed. Reload before saving.'; end if;
 if cardinality(p_areas)=0 and exists(select 1 from public.organization_areas where organization_id=p_org) then
  raise exception 'Operating areas cannot be cleared once declared, because project and assignment areas are enforced against them. Replace them with the areas the organization actually operates in (a whole country/province/division area is a complete choice).';
 end if;
 if exists(select 1 from unnest(p_areas) g where not exists(select 1 from public.geographies where id=g and kind in ('country','province','division','district','taluka','uc','village','ward') and (app_private.geo_active(id) or exists(select 1 from public.organization_areas old where old.organization_id=p_org and old.geography_id=g)))) then raise exception 'Choose active whole-country, province, division, district, taluka, union council, village or ward areas; existing inactive areas may be retained'; end if;
 foreach label in array p_programs loop
 if label is null or length(trim(label)) not between 2 and 100 then raise exception 'Program names need 2 to 100 characters'; end if;
 end loop;
 delete from public.organization_areas where organization_id=p_org;
 insert into public.organization_areas select p_org,g from (select distinct unnest(p_areas) g) x;
 delete from public.organization_programs where organization_id=p_org;
 insert into public.organization_programs select p_org,trim(x) from unnest(p_programs) x group by trim(x);
 update public.organizations set operations_version=operations_version+1 where id=p_org;
 insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),p_org,'ngo_operations_updated',jsonb_build_object('areas',p_areas,'programs',p_programs,'previous_version',v));
 end; $$;

-- ---------------------------------------------------------------------------
-- Project geography enforcement (draft save + materialize/publish/direct)
-- ---------------------------------------------------------------------------
create or replace function public.save_organization_project_draft(
  p_id uuid,p_organization uuid,p_title text,p_template uuid,p_geography uuid,p_target integer,
  p_start date,p_end date,p_purpose text,p_consent_version text,p_consent_notice text,p_version integer
) returns integer
language plpgsql security definer set search_path='' as $$
declare d public.survey_project_drafts; v integer;
begin
  if not app_private.ngo_admin(p_organization) then raise exception 'Active Organization Admin required';end if;
  if p_id is null then raise exception 'Project draft ID required';end if;
  if p_title is null or length(p_title)>150
    or p_purpose is null or length(p_purpose)>2000
    or p_consent_version is null or length(p_consent_version)>100
    or p_consent_notice is null or length(p_consent_notice)>5000
    or (p_target is not null and p_target not between 1 and 1000000)
    or (p_start is not null and p_end is not null and p_end<p_start)
  then raise exception 'Invalid project draft';end if;
  if p_template is not null and not exists(
    select 1 from public.survey_templates t
    where t.id=p_template and t.moderation_status='allowed'
      and (t.organization_id is null or t.organization_id=p_organization)
  ) then raise exception 'Choose an allowed FieldLance template or an allowed published template owned by this Organization';end if;
  if p_geography is not null and not app_private.geo_active(p_geography) then raise exception 'Choose an active collection area';end if;
  perform app_private.assert_geography_within_org_areas(p_organization,p_geography,'Project area');

  perform pg_advisory_xact_lock(hashtext('project-draft:'||p_id::text));
  select * into d from public.survey_project_drafts where id=p_id for update;
  if found then
    if d.organization_id is distinct from p_organization or not app_private.ngo_admin(d.organization_id) then raise exception 'Project draft access denied';end if;
    if d.approved_project_id is not null or d.review_status not in ('draft','changes_requested') then raise exception 'Project draft is locked after publication';end if;
    if p_version is distinct from d.version then raise exception 'Project draft changed. Reopen it before editing';end if;
    update public.survey_project_drafts
      set title=trim(p_title),template_id=p_template,geography_id=p_geography,target=p_target,
          start_date=p_start,end_date=p_end,purpose=trim(p_purpose),consent_version=trim(p_consent_version),
          consent_notice=trim(p_consent_notice),version=version+1,updated_at=now()
      where id=p_id returning version into v;
  else
    if p_version is distinct from 0 then raise exception 'Project draft missing';end if;
    insert into public.survey_project_drafts(
      id,organization_id,created_by,title,template_id,geography_id,target,start_date,end_date,
      purpose,consent_version,consent_notice
    ) values(
      p_id,p_organization,auth.uid(),trim(p_title),p_template,p_geography,p_target,p_start,p_end,
      trim(p_purpose),trim(p_consent_version),trim(p_consent_notice)
    ) returning version into v;
  end if;
  insert into public.audit_events(actor_id,organization_id,action,detail)
    values(auth.uid(),p_organization,'survey_project_draft_saved',jsonb_build_object('draft_id',p_id,'version',v));
  return v;
end $$;

create or replace function app_private.materialize_survey_project(
  p_org uuid,p_title text,p_template uuid,p_geography uuid,p_target integer,
  p_start date,p_end date,p_purpose text,p_consent_version text,p_consent_notice text
) returns uuid
language plpgsql security definer set search_path='' as $$
declare result uuid;
begin
  if not exists(select 1 from public.organizations where id=p_org and status='active')
    or not exists(
      select 1 from public.survey_templates t
      where t.id=p_template
        and t.moderation_status='allowed'
        and (t.organization_id is null or t.organization_id=p_org)
    )
    or not app_private.geo_active(p_geography)
  then raise exception 'Active Organization, geography and allowed published template for this Organization required';end if;
  perform app_private.assert_geography_within_org_areas(p_org,p_geography,'Project area');
  if p_title is null or length(trim(p_title)) not between 3 and 150
    or p_target is null or p_target not between 1 and 1000000
    or p_start is null or p_end is null or p_end<p_start
    or p_purpose is null or length(trim(p_purpose)) not between 10 and 2000
    or p_consent_version is null or length(trim(p_consent_version)) not between 1 and 100
    or p_consent_notice is null or length(trim(p_consent_notice)) not between 20 and 5000
  then raise exception 'Valid project dates, target, purpose and consent wording required';end if;
  insert into public.survey_projects(
    organization_id,title,template_id,geography_id,target,start_date,end_date,purpose,
    consent_version,consent_notice,created_by
  ) values(
    p_org,trim(p_title),p_template,p_geography,p_target,p_start,p_end,trim(p_purpose),
    trim(p_consent_version),trim(p_consent_notice),auth.uid()
  ) returning id into result;
  return result;
end;$$;

-- ---------------------------------------------------------------------------
-- Assignment / focal-area enforcement (within project AND operating areas)
-- ---------------------------------------------------------------------------
create or replace function public.assign_project_staff(
  p_project uuid,p_user uuid,p_role text,p_areas uuid[],p_starts date,p_ends date
) returns uuid language plpgsql security definer set search_path='' as $$
declare p public.survey_projects;new_id uuid;area uuid;area_count integer:=coalesce(cardinality(p_areas),0);
begin
  if not app_private.can_manage_project_team(p_project) then raise exception 'NGO Admin or POEM survey management permission required';end if;
  select * into p from public.survey_projects where id=p_project for update;
  if not found then raise exception 'Survey project not found';end if;
  if p_role not in ('project_manager','area_focal_person') then raise exception 'Valid project staff role required';end if;
  if p_starts is null or p_starts<p.start_date or p_starts>p.end_date or p_ends is not null and (p_ends<p_starts or p_ends>p.end_date) then raise exception 'Project staff dates must fit the survey project';end if;
  if not exists(
    select 1 from public.accounts a
    join public.organization_memberships m on m.user_id=a.id and m.organization_id=p.organization_id
    where a.id=p_user and a.status='active' and m.status='active' and m.role in ('member','ngo_admin')
  ) then raise exception 'Project staff must have an active membership in this Partner NGO';end if;
  if exists(select 1 from public.project_staff_assignments s where s.project_id=p_project and s.user_id=p_user and s.status='active') then raise exception 'This account already has an active project staff assignment';end if;
  if p_role='project_manager' and area_count<>0 then raise exception 'Project Manager covers the full project and must not have area scopes';end if;
  if p_role='area_focal_person' and area_count not between 1 and 25 then raise exception 'Area Focal Person requires 1 to 25 project areas';end if;
  if area_count<>(select count(distinct x) from unnest(coalesce(p_areas,array[]::uuid[])) x) then raise exception 'Project staff areas must be unique';end if;
  foreach area in array coalesce(p_areas,array[]::uuid[]) loop
    if not app_private.geo_active(area) or not app_private.geo_contains(p.geography_id,area) then raise exception 'Each focal area must be active and inside the survey project area';end if;
    perform app_private.assert_geography_within_org_areas(p.organization_id,area,'Focal area');
  end loop;
  insert into public.project_staff_assignments(project_id,user_id,role,starts_at,ends_at,assigned_by)
  values(p_project,p_user,p_role,p_starts,p_ends,auth.uid()) returning id into new_id;
  if p_role='area_focal_person' then
    insert into public.project_staff_areas(assignment_id,geography_id)
    select new_id,x from unnest(p_areas) x;
  end if;
  insert into public.notifications(user_id,title,body)
  values(p_user,'Project team assignment','You were assigned a project-scoped POEM role. Access is limited to this project and its authorized area.');
  insert into public.audit_events(actor_id,subject_id,organization_id,action,detail)
  values(auth.uid(),p_user,p.organization_id,'project_staff_assigned',jsonb_build_object('assignment',new_id,'project',p_project,'role',p_role,'areas',coalesce(p_areas,array[]::uuid[]),'starts_at',p_starts,'ends_at',p_ends));
  return new_id;
end;$$;

create or replace function public.set_survey_assignment_scope(p_project uuid,p_user uuid,p_geography uuid,p_active boolean)
returns void language plpgsql security definer set search_path='' as $$
declare p public.survey_projects;
begin
  if not app_private.can_manage_project(p_project) then raise exception 'Project management permission required';end if;
  select * into p from public.survey_projects where id=p_project for update;
  if not found or p_active is null then raise exception 'Project and assignment decision required';end if;
  if not p_active then
    update public.survey_assignments set active=false where project_id=p_project and user_id=p_user;
    if not found then raise exception 'Survey assignment not found';end if;
  else
    if p.status<>'active' then raise exception 'Active project required for assignment';end if;
    if p_geography is null or not app_private.geo_active(p_geography) or not app_private.geo_contains(p.geography_id,p_geography) then raise exception 'Choose an active collection area inside this project';end if;
    perform app_private.assert_geography_within_org_areas(p.organization_id,p_geography,'Collection area');
    if not exists(
      select 1 from public.accounts a join public.volunteer_profiles v on v.user_id=a.id
      where a.id=p_user and a.status='active' and v.status='verified'
    ) then raise exception 'Assign a published active volunteer';end if;
    if not app_private.has_accepted_collection_assignment(p_project,p_user) then raise exception 'Worker acceptance required: select the application, send a formal offer and wait for acceptance';end if;
    if not app_private.project_recruitment_verification_ready(p_project,p_user) then raise exception 'Current project independent verification requirements are not satisfied';end if;
    insert into public.survey_assignments(project_id,user_id,active,collection_geography_id)
    values(p_project,p_user,true,p_geography)
    on conflict(project_id,user_id) do update set active=true,collection_geography_id=excluded.collection_geography_id;
  end if;
  insert into public.notifications(user_id,title,body)
  values(p_user,'Survey assignment updated','Open My Assigned Surveys to see your current field assignment and collection area.');
  insert into public.audit_events(actor_id,subject_id,organization_id,action,detail)
  values(auth.uid(),p_user,p.organization_id,'survey_assignment_scope_changed',jsonb_build_object('project',p_project,'active',p_active,'collection_geography',case when p_active then p_geography else null end));
end;$$;

-- ---------------------------------------------------------------------------
-- Staff save_organization: no ngo_manager direct-create / status flip
-- ---------------------------------------------------------------------------
create or replace function public.save_organization(p_id uuid,p_data jsonb) returns uuid language plpgsql security definer set search_path='' as $$
 declare result_id uuid; o public.organizations; new_status text; identity_changed boolean;
 begin
 if not app_private.can_manage_ngos() then raise exception 'POEM admin access required'; end if;
 if p_data is null or jsonb_typeof(p_data)<>'object' or octet_length(p_data::text)>12000 or coalesce(p_data->>'status','pending') not in ('pending','active','inactive','suspended') then raise exception 'Invalid organization'; end if;
 if length(trim(coalesce(p_data->>'name',''))) not between 2 and 200
    or length(coalesce(p_data->>'registration_number',''))>100
    or length(coalesce(p_data->>'contact_person',''))>200
    or length(coalesce(p_data->>'email',''))>320
    or length(coalesce(p_data->>'phone',''))>40
    or length(coalesce(p_data->>'address',''))>1000
    or length(coalesce(p_data->>'areas',''))>4000
    or length(coalesce(p_data->>'programs',''))>4000
 then raise exception 'Organization name required and fields must be within their limits'; end if;
 new_status:=coalesce(p_data->>'status','pending');
 if p_id is null then
  -- Direct creation bypasses Partner NGO application/document review, so it
  -- is platform-admin only. ngo_manager routes applicants through the
  -- application and approves/rejects there instead.
  if not app_private.is_admin() then
   raise exception 'Organizations cannot be created directly by an NGO manager. The organization must apply through the Partner NGO application so its identity and documents are reviewed before approval.';
  end if;
  if new_status in ('active','pending') then
   perform app_private.assert_org_identity_available(trim(p_data->>'name'),coalesce(p_data->>'registration_number',''),null);
  end if;
  insert into public.organizations(name,registration_number,contact_person,email,phone,address,areas,programs,status) values(trim(p_data->>'name'),trim(coalesce(p_data->>'registration_number','')),coalesce(p_data->>'contact_person',''),coalesce(p_data->>'email',''),coalesce(p_data->>'phone',''),coalesce(p_data->>'address',''),coalesce(p_data->>'areas',''),coalesce(p_data->>'programs',''),new_status) returning id into result_id;
  insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),result_id,'organization_saved',jsonb_build_object('status',new_status,'name',trim(p_data->>'name'),'registration_number',trim(coalesce(p_data->>'registration_number','')),'created',true));
 else
  select * into o from public.organizations where id=p_id for update;
  if not found then raise exception 'Organization not found'; end if;
  identity_changed:=app_private.normalize_org_name(p_data->>'name')<>app_private.normalize_org_name(o.name)
    or app_private.normalize_registration_number(p_data->>'registration_number')<>app_private.normalize_registration_number(o.registration_number);
  if not app_private.is_admin() then
   if identity_changed then
    raise exception 'Organization name and registration number cannot be changed directly after approval. Submit an organization identity change request for platform re-verification.';
   end if;
   if new_status<>o.status then
    raise exception 'Organization status cannot be changed by an NGO manager here. Use the application/approval process, or ask a platform admin.';
   end if;
  else
   if not (
     (o.status='pending' and new_status in ('pending','active','inactive'))
     or (o.status='active' and new_status in ('active','suspended','inactive'))
     or (o.status='suspended' and new_status in ('suspended','active','inactive'))
     or (o.status='inactive' and new_status in ('inactive','pending','active'))
   ) then
    raise exception 'Organization status cannot move from % to % directly.',o.status,new_status;
   end if;
   if new_status in ('active','pending') and (identity_changed or o.status not in ('active','pending')) then
    perform app_private.assert_org_identity_available(trim(p_data->>'name'),coalesce(p_data->>'registration_number',''),p_id);
   end if;
  end if;
  update public.organizations set name=trim(p_data->>'name'),registration_number=trim(coalesce(p_data->>'registration_number','')),contact_person=coalesce(p_data->>'contact_person',''),email=coalesce(p_data->>'email',''),phone=coalesce(p_data->>'phone',''),address=coalesce(p_data->>'address',''),areas=coalesce(p_data->>'areas',''),programs=coalesce(p_data->>'programs',''),status=new_status where id=p_id returning id into result_id;
  insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),result_id,'organization_saved',jsonb_build_object('status',new_status,'previous_status',o.status,'identity_changed',identity_changed,'previous_name',o.name,'name',trim(p_data->>'name'),'previous_registration_number',o.registration_number,'registration_number',trim(coalesce(p_data->>'registration_number',''))));
 end if;
 return result_id;
 end; $$;

-- ---------------------------------------------------------------------------
-- Organization settings: identity changes require re-verification
-- ---------------------------------------------------------------------------
create table public.organization_identity_change_requests(
 id uuid primary key default gen_random_uuid(),
 organization_id uuid not null references public.organizations(id),
 requested_by uuid not null references public.accounts(id),
 current_name text not null,
 current_registration_number text not null default '',
 proposed_name text not null check(length(trim(proposed_name)) between 2 and 200),
 proposed_registration_number text not null default '' check(length(proposed_registration_number)<=100),
 reason text not null check(length(trim(reason)) between 5 and 2000),
 status text not null default 'pending' check(status in ('pending','approved','rejected')),
 review_note text not null default '' check(length(review_note)<=2000),
 reviewed_by uuid references public.accounts(id),
 reviewed_at timestamptz,
 version integer not null default 1,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now()
);
create unique index organization_identity_change_one_pending
 on public.organization_identity_change_requests(organization_id) where status='pending';
alter table public.organization_identity_change_requests enable row level security;
revoke all on public.organization_identity_change_requests from anon,authenticated;
grant select on public.organization_identity_change_requests to authenticated;
grant all on public.organization_identity_change_requests to service_role;
create policy organization_identity_change_read on public.organization_identity_change_requests
 for select to authenticated
 using(app_private.is_active() and (app_private.org_settings_access(organization_id) or app_private.can_manage_ngos()));

create or replace function public.save_organization_settings(p_org uuid,p_data jsonb,p_version integer) returns void language plpgsql security definer set search_path='' as $$
declare o public.organizations; identity_changed boolean;
begin
 select * into o from public.organizations where id=p_org for update;
 if not found or not app_private.org_settings_access(p_org) then raise exception 'Organization settings permission required'; end if;
 if o.settings_version is distinct from p_version then raise exception 'Settings changed; reload before saving'; end if;
 if p_data is null or jsonb_typeof(p_data)<>'object' or octet_length(p_data::text)>8000 or length(trim(coalesce(p_data->>'name',''))) not between 2 and 200
    or length(coalesce(p_data->>'registration_number',''))>100
    or length(coalesce(p_data->>'contact_person',''))>200
    or length(coalesce(p_data->>'email',''))>320
    or length(coalesce(p_data->>'phone',''))>40
    or length(coalesce(p_data->>'address',''))>1000
 then raise exception 'Valid organization details required'; end if;
 if exists(select 1 from jsonb_object_keys(p_data) k where k not in ('name','registration_number','contact_person','email','phone','address')) then raise exception 'Unsupported settings field'; end if;
 identity_changed:=app_private.normalize_org_name(p_data->>'name')<>app_private.normalize_org_name(o.name)
   or app_private.normalize_registration_number(p_data->>'registration_number')<>app_private.normalize_registration_number(o.registration_number);
 if identity_changed and not app_private.is_admin() then
  raise exception 'Organization name and registration number cannot be changed directly after approval. Submit an identity change request for platform re-verification; contact details can still be saved with the current name and registration number.';
 end if;
 if identity_changed and o.status in ('active','pending') then
  perform app_private.assert_org_identity_available(trim(p_data->>'name'),coalesce(p_data->>'registration_number',''),p_org);
 end if;
 update public.organizations set name=trim(p_data->>'name'),registration_number=trim(coalesce(p_data->>'registration_number','')),contact_person=coalesce(p_data->>'contact_person',''),email=coalesce(p_data->>'email',''),phone=coalesce(p_data->>'phone',''),address=coalesce(p_data->>'address',''),settings_version=settings_version+1 where id=p_org;
 insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),p_org,'organization_settings_saved',jsonb_build_object('version',p_version,'identity_changed',identity_changed,'previous_name',o.name,'name',trim(p_data->>'name'),'previous_registration_number',o.registration_number,'registration_number',trim(coalesce(p_data->>'registration_number',''))));
end;$$;

create function public.request_organization_identity_change(p_org uuid,p_name text,p_registration text,p_reason text)
returns uuid language plpgsql security definer set search_path='' as $$
declare o public.organizations; result uuid;
begin
 select * into o from public.organizations where id=p_org for update;
 if not found or not app_private.org_settings_access(p_org) then raise exception 'Organization settings permission required'; end if;
 if p_name is null or length(trim(p_name)) not between 2 and 200
    or length(coalesce(p_registration,''))>100
    or p_reason is null or length(trim(p_reason)) not between 5 and 2000 then
  raise exception 'Proposed name (2-200 characters), registration number and a reason (5-2000 characters) are required';
 end if;
 if trim(coalesce(p_registration,''))='' and trim(o.registration_number)<>'' then
  raise exception 'Proposed registration number cannot be blanked; enter the corrected registration number';
 end if;
 if app_private.normalize_org_name(p_name)=app_private.normalize_org_name(o.name)
    and app_private.normalize_registration_number(p_registration)=app_private.normalize_registration_number(o.registration_number) then
  raise exception 'Proposed name and registration number are the same as the current identity; no re-verification is needed';
 end if;
 if exists(select 1 from public.organization_identity_change_requests where organization_id=p_org and status='pending') then
  raise exception 'An identity change request is already pending review for this organization';
 end if;
 perform app_private.assert_org_identity_available(trim(p_name),coalesce(p_registration,''),p_org);
 insert into public.organization_identity_change_requests(
  organization_id,requested_by,current_name,current_registration_number,proposed_name,proposed_registration_number,reason
 ) values(p_org,auth.uid(),o.name,o.registration_number,trim(p_name),trim(coalesce(p_registration,'')),trim(p_reason))
 returning id into result;
 insert into public.notifications(user_id,title,body)
 select id,'Organization identity change requested','An organization asked to change its verified name/registration number. Review it before the change takes effect.'
 from public.accounts where status='active' and platform_role in ('super_admin','admin','ngo_manager') and id<>auth.uid();
 insert into public.audit_events(actor_id,organization_id,action,detail)
 values(auth.uid(),p_org,'organization_identity_change_requested',jsonb_build_object('request',result,'current_name',o.name,'proposed_name',trim(p_name),'current_registration_number',o.registration_number,'proposed_registration_number',trim(coalesce(p_registration,'')),'reason',trim(p_reason)));
 return result;
end;$$;

create function public.review_organization_identity_change(p_id uuid,p_decision text,p_note text,p_version integer)
returns void language plpgsql security definer set search_path='' as $$
declare r public.organization_identity_change_requests; o public.organizations;
begin
 if not app_private.can_manage_ngos() then raise exception 'FieldLance NGO management permission required'; end if;
 if p_decision not in ('approved','rejected') or p_note is null or length(trim(p_note)) not between 3 and 2000 then
  raise exception 'Valid identity-change decision and note required';
 end if;
 select * into r from public.organization_identity_change_requests where id=p_id for update;
 if not found then raise exception 'Identity change request not found'; end if;
 if r.requested_by=auth.uid() then raise exception 'You cannot review your own identity change request'; end if;
 if exists(select 1 from public.organization_memberships where organization_id=r.organization_id and user_id=auth.uid() and status='active') then
  raise exception 'Independent platform reviewer required for organization identity changes';
 end if;
 if r.status<>'pending' then raise exception 'Identity change request is no longer pending'; end if;
 if r.version is distinct from p_version then raise exception 'Identity change request changed. Reload before reviewing.'; end if;
 select * into o from public.organizations where id=r.organization_id for update;
 if p_decision='approved' then
  if o.status in ('active','pending') then
   perform app_private.assert_org_identity_available(r.proposed_name,r.proposed_registration_number,r.organization_id);
  end if;
  update public.organizations set name=r.proposed_name,registration_number=r.proposed_registration_number where id=r.organization_id;
 end if;
 update public.organization_identity_change_requests
  set status=p_decision,review_note=trim(p_note),reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now(),version=version+1
  where id=p_id;
 insert into public.notifications(user_id,title,body) values(
  r.requested_by,
  case p_decision when 'approved' then 'Organization identity change approved' else 'Organization identity change rejected' end,
  case p_decision when 'approved' then 'Your organization name/registration change was verified and is now in effect.' else 'Your organization identity change was not approved. Open Organization Settings to read the review note.' end
 );
 insert into public.audit_events(actor_id,subject_id,organization_id,action,detail)
 values(auth.uid(),r.requested_by,r.organization_id,'organization_identity_change_reviewed',jsonb_build_object('request',p_id,'decision',p_decision,'note',trim(p_note),'previous_name',o.name,'name',case when p_decision='approved' then r.proposed_name else o.name end,'previous_registration_number',o.registration_number,'registration_number',case when p_decision='approved' then r.proposed_registration_number else o.registration_number end));
end;$$;

revoke all on function public.request_organization_identity_change(uuid,text,text,text),public.review_organization_identity_change(uuid,text,text,integer) from public,anon,authenticated;
grant execute on function public.request_organization_identity_change(uuid,text,text,text),public.review_organization_identity_change(uuid,text,text,integer) to authenticated;

-- ---------------------------------------------------------------------------
-- Application submit/approval duplicate-identity refusal
-- ---------------------------------------------------------------------------
create or replace function public.submit_partner_ngo_application(p_id uuid,p_version integer)
returns void language plpgsql security definer set search_path='' as $$
declare a public.partner_ngo_applications;
begin
 if not app_private.is_active() then raise exception 'Active account required'; end if;
 select * into a from public.partner_ngo_applications where id=p_id and applicant_user_id=auth.uid() for update;
 if not found then raise exception 'NGO application not found'; end if;
 if a.status not in ('draft','changes_requested') then raise exception 'Application is not ready for submission'; end if;
 if a.version is distinct from p_version then raise exception 'NGO application changed. Reload before submitting.'; end if;
 if length(trim(a.organization_name))<2 or length(trim(a.registration_number))<2 or length(trim(a.legal_type))<2
    or length(trim(a.representative_name))<2 or length(trim(a.representative_title))<2 or length(trim(a.email))<5 or strpos(a.email,'@')<2
    or length(trim(a.phone))<7 or length(trim(a.address))<10 or cardinality(a.operating_area_ids)<1 or cardinality(a.program_names)<1 then
  raise exception 'Complete organization, registration type, representative, contact, address, program and operating-area details before submission';
 end if;
 -- Duplicate identity: an active/pending organization, or another already
 -- submitted application, with the same normalized name/registration.
 perform app_private.assert_org_identity_available(a.organization_name,a.registration_number,null);
 if exists(select 1 from public.partner_ngo_applications x
   where x.id<>a.id and x.status='submitted'
     and (app_private.normalize_org_name(x.organization_name)=app_private.normalize_org_name(a.organization_name)
       or app_private.normalize_registration_number(x.registration_number)=app_private.normalize_registration_number(a.registration_number))) then
  raise exception 'Another submitted Partner NGO application already uses this organization name or registration number. If this is the same organization, coordinate with its applicant instead of submitting a duplicate.';
 end if;
 if exists(select 1 from public.partner_ngo_application_documents d where d.application_id=a.id and d.state in ('uploading','deleting')) then
  raise exception 'Finish pending document uploads or removals before submission';
 end if;
 if not exists(select 1 from public.partner_ngo_application_documents d where d.application_id=a.id and d.state='ready' and d.kind='registration_proof') then
  raise exception 'Upload registration or legal proof before submission';
 end if;
 update public.partner_ngo_applications set status='submitted',submitted_at=now(),updated_at=now(),version=version+1 where id=a.id;
 insert into public.notifications(user_id,title,body)
 select id,'Partner NGO application submitted','A new Partner NGO application is ready for FieldLance review.'
 from public.accounts where status='active' and platform_role in ('super_admin','admin','ngo_manager') and id<>auth.uid();
 insert into public.audit_events(actor_id,subject_id,action,detail)
 values(auth.uid(),auth.uid(),'partner_ngo_application_submitted',jsonb_build_object('application',a.id));
end;
$$;

create or replace function public.review_partner_ngo_application(p_id uuid,p_decision text,p_note text,p_version integer)
returns uuid language plpgsql security definer set search_path='' as $$
declare
 a public.partner_ngo_applications;
 org_id uuid;
 area_label text;
 program_label text;
begin
 if not app_private.can_manage_ngos() then raise exception 'FieldLance NGO management permission required'; end if;
 if p_decision not in ('changes_requested','approved','rejected') or p_note is null or length(trim(p_note)) not between 3 and 2000 then raise exception 'Valid NGO application decision and note required'; end if;
 select * into a from public.partner_ngo_applications where id=p_id for update;
 if not found then raise exception 'NGO application not found'; end if;
 if a.applicant_user_id=auth.uid() then raise exception 'You cannot review your own NGO application'; end if;
 if a.status<>'submitted' then raise exception 'Submitted NGO application required'; end if;
 if a.version is distinct from p_version then raise exception 'NGO application changed. Reload before reviewing.'; end if;
 if p_decision='approved' then
  if not exists(select 1 from public.partner_ngo_application_documents d where d.application_id=a.id and d.state='ready' and d.kind='registration_proof' and d.review_status='accepted') then
   raise exception 'Accept registration/legal proof before approving the NGO';
  end if;
  if exists(select 1 from public.partner_ngo_application_documents d where d.application_id=a.id and d.state='ready' and d.review_status<>'accepted') then
   raise exception 'Review every current application document before approving the NGO';
  end if;
  if a.organization_id is not null then raise exception 'Application is already linked to an organization'; end if;
  -- Approval must never mint a duplicate identity, even if a matching
  -- organization was created after this application was submitted.
  perform app_private.assert_org_identity_available(a.organization_name,a.registration_number,null);
  select string_agg(g.name,', ' order by g.name) into area_label from public.geographies g where g.id=any(a.operating_area_ids);
  select string_agg(x,', ' order by x) into program_label from unnest(a.program_names) x;
  insert into public.organizations(name,registration_number,contact_person,email,phone,address,areas,programs,status)
   values(a.organization_name,a.registration_number,a.representative_name,a.email,a.phone,a.address,coalesce(area_label,''),coalesce(program_label,''),'active')
   returning id into org_id;
  insert into public.organization_areas(organization_id,geography_id) select org_id,x from unnest(a.operating_area_ids) x on conflict do nothing;
  insert into public.organization_programs(organization_id,name) select org_id,trim(x) from unnest(a.program_names) x on conflict do nothing;
  insert into public.organization_memberships(organization_id,user_id,role,status)
   values(org_id,a.applicant_user_id,'ngo_admin','active')
   on conflict(organization_id,user_id) do update set role='ngo_admin',status='active';
  update public.partner_ngo_applications set organization_id=org_id,status='approved',review_note=trim(p_note),reviewed_by=auth.uid(),reviewed_at=now(),approved_at=now(),updated_at=now(),version=version+1 where id=a.id;
 else
  update public.partner_ngo_applications set status=p_decision,review_note=trim(p_note),reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now(),version=version+1 where id=a.id;
 end if;
 insert into public.notifications(user_id,title,body) values(
  a.applicant_user_id,
  case p_decision when 'approved' then 'Partner NGO approved' when 'changes_requested' then 'Partner NGO application needs changes' else 'Partner NGO application reviewed' end,
  case p_decision when 'approved' then 'Your organization is active. Switch to its NGO workspace to continue.' when 'changes_requested' then 'FieldLance requested changes to your Partner NGO application. Open the application to update and resubmit.' else 'FieldLance completed the review of your Partner NGO application. Open it to read the decision.' end
 );
 insert into public.audit_events(actor_id,subject_id,organization_id,action,detail)
 values(auth.uid(),a.applicant_user_id,org_id,'partner_ngo_application_reviewed',jsonb_build_object('application',a.id,'decision',p_decision,'note',trim(p_note)));
 return org_id;
end;
$$;
