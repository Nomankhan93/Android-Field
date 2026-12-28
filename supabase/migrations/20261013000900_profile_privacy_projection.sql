-- Profile privacy package (volunteers audit V-1 / B-03, owner-approved
-- 2026-12-28). Directory search returns a minimal card only; the full
-- profile is a separate authorized RPC with field-level redaction by
-- relationship stage and audit-logged reads. Direct table SELECT on
-- profile detail columns is revoked (column-scoped grant, same pattern
-- as survey response redaction 00840). Repo-only until owner db push;
-- the frontend degrades gracefully before that. Real GPS/ID/money OFF.
--
-- Tiers:
--   card        search_volunteers rows: name, skills, languages,
--               availability, geography_id (area), status and the
--               independent-verification badge. Never phone, home
--               address (details.area/address), union council or
--               reference contacts.
--   recruitment get_volunteer_profile for an NGO admin whose only
--               relationship is weak (offered assignment, pending or
--               accepted invitation on an open opportunity, or a
--               legacy profile share): professional fields only,
--               contact/address/references/photo withheld.
--   full        accepted (active) assignment, active survey
--               assignment, or the subject's active membership of an
--               organization the caller admins: contact fields too.
--   staff       can_manage_volunteers (profile/document review need).
--   self        the profile owner.
-- Offered/pending relationships never unlock the full profile. Peers
-- and unrelated organizations are refused. Every non-self
-- get_volunteer_profile read writes an audit_events row.

-- Allowlisted detail projections. Unknown/future detail keys are never
-- returned at any tier, so a new sensitive key cannot auto-disclose.
create function app_private.profile_details_projection(details jsonb, tier text)
returns jsonb language sql immutable set search_path='' as $$
  select coalesce(jsonb_object_agg(key, value), '{}'::jsonb)
  from jsonb_each(coalesce(details, '{}'::jsonb))
  where key = any(case tier
    when 'card' then array['full_name','skills','languages','availability']
    when 'recruitment' then array['full_name','skills','languages','availability',
      'education','experience','bio','preference','transport','smartphone',
      'preferred_areas']
    else array['full_name','phone','area','address','union_council','education',
      'skills','languages','experience','availability','preference','transport',
      'smartphone','preferred_areas','references','bio']
  end);
$$;

-- Relationship tier of the caller towards a subject within one
-- organization (org may be null for platform/self checks). Returns
-- 'self', 'staff', 'full', 'recruitment', or null (refused).
create function app_private.profile_access_tier(org uuid, subject uuid)
returns text language sql stable security definer set search_path='' as $$
  select case
    when not app_private.is_active() then null
    when subject = auth.uid() then 'self'
    when app_private.can_manage_volunteers() then 'staff'
    when org is null or not app_private.ngo_admin(org) then null
    when not exists(
      select 1 from public.accounts a
      join public.volunteer_profiles v on v.user_id = a.id
      where a.id = subject and a.status = 'active' and v.status <> 'suspended'
    ) then null
    when exists(
      select 1 from public.work_assignments w
      where w.organization_id = org and w.user_id = subject and w.status = 'active'
    ) or exists(
      select 1 from public.survey_assignments sa
      join public.survey_projects p on p.id = sa.project_id
      where p.organization_id = org and sa.user_id = subject and sa.active
    ) or exists(
      select 1 from public.organization_memberships m
      where m.organization_id = org and m.user_id = subject and m.status = 'active'
    ) then 'full'
    when exists(
      select 1 from public.work_assignments w
      where w.organization_id = org and w.user_id = subject and w.status = 'offered'
    ) or exists(
      select 1 from public.work_invitations i
      join public.work_opportunities o on o.id = i.opportunity_id
      where i.organization_id = org and i.user_id = subject
        and i.status in ('pending','accepted')
        and o.status = 'open' and o.reply_by > now()
    ) or exists(
      select 1 from public.profile_shares s
      where s.organization_id = org and s.user_id = subject
    ) then 'recruitment'
    else null
  end;
$$;

revoke all on function app_private.profile_details_projection(jsonb,text),
  app_private.profile_access_tier(uuid,uuid) from public,anon,authenticated;
grant execute on function app_private.profile_access_tier(uuid,uuid) to authenticated;

-- Minimal-card directory search. Same caller gates, filters and
-- eligibility as before; only the projection changes. SECURITY
-- DEFINER because authenticated no longer holds SELECT on the
-- details column the filters read; the gates above are unchanged.
create or replace function public.search_volunteers(p_org uuid default null,p_query text default '',p_geography uuid default null,p_skill text default '',p_language text default '',p_availability text default '',p_status text default '',p_shortlist text default '',p_page integer default 0)
 returns jsonb language plpgsql stable security definer set search_path='' as $$
 declare result jsonb;
 begin
 if not app_private.is_active() then raise exception 'Active account required'; end if;
 if p_org is null and not app_private.can_manage_volunteers() then raise exception 'Volunteer management permission required'; end if;
 if p_org is not null and not app_private.ngo_admin(p_org) then raise exception 'Active NGO admin membership required'; end if;
 if p_page is null or p_page<0 or p_page>100000 or p_query is null or p_skill is null or p_language is null or length(p_query)>100 or length(p_skill)>100 or length(p_language)>100 or p_availability is null or p_availability not in ('','Part-time','Full-time','Weekends','Unavailable') or p_status is null or p_status not in ('','draft','pending','verified','correction_required','suspended') or p_shortlist is null or p_shortlist not in ('','any','shortlisted','considering','selected','not_selected') then raise exception 'Invalid directory filters or page'; end if;
 with recursive areas as (select id from public.geographies where id=p_geography union all select g.id from public.geographies g join areas a on g.parent_id=a.id),
 matched as materialized (
 select p.user_id,p.geography_id,p.status,
   app_private.has_independent_verification('volunteer',p.user_id) as independently_verified,
   app_private.profile_details_projection(p.details,'card') as details,
   s.status as shortlist_status,s.note as shortlist_note,s.version as shortlist_version,
   lower(coalesce(p.details->>'full_name','')) as sort_name
 from public.volunteer_profiles p left join public.volunteer_shortlists s on s.user_id=p.user_id and s.organization_id=p_org
 where (p_org is null or app_private.ngo_profile_access(p_org,p.user_id))
 and (p_geography is null or p.geography_id in (select id from areas))
 and (p_query='' or strpos(lower(coalesce(p.details->>'full_name','')),lower(trim(p_query)))>0)
 and (p_skill='' or strpos(lower(coalesce(p.details->>'skills','')),lower(trim(p_skill)))>0)
 and (p_language='' or strpos(lower(coalesce(p.details->>'languages','')),lower(trim(p_language)))>0)
 and (p_availability='' or p.details->>'availability'=p_availability)
 and (p_status='' or p.status=p_status)
 and (p_shortlist='' or (p_shortlist='any' and s.status is not null) or s.status=p_shortlist)
 ), batch as (select * from matched order by sort_name,user_id limit 50 offset p_page*50)
 select jsonb_build_object('rows',coalesce((select jsonb_agg(jsonb_build_object(
   'user_id',b.user_id,'geography_id',b.geography_id,'status',b.status,
   'independently_verified',b.independently_verified,'details',b.details,
   'shortlist_status',b.shortlist_status,'shortlist_note',b.shortlist_note,
   'shortlist_version',b.shortlist_version) order by b.sort_name,b.user_id) from batch b),'[]'::jsonb),
   'total',(select count(*) from matched),'page',p_page,'page_size',50) into result;
 return result;
 end; $$;

-- Detail-on-demand profile read with tier redaction + read audit.
create function public.get_volunteer_profile(p_user uuid, p_org uuid default null)
returns jsonb language plpgsql security definer set search_path='' as $$
declare
  tier text;
  p public.volunteer_profiles;
  full_access boolean;
begin
  if p_user is null then raise exception 'Profile not available'; end if;
  tier := app_private.profile_access_tier(p_org, p_user);
  if tier is null then raise exception 'Profile not available'; end if;
  select * into p from public.volunteer_profiles where user_id = p_user;
  if not found then raise exception 'Profile not available'; end if;
  full_access := tier in ('self','staff','full');
  if tier <> 'self' then
    insert into public.audit_events(actor_id,subject_id,organization_id,action,detail)
    values(auth.uid(),p_user,p_org,'profile_read',
      jsonb_build_object('tier',tier,'contact_fields',full_access));
  end if;
  return jsonb_build_object(
    'user_id',p.user_id,
    'geography_id',p.geography_id,
    'status',p.status,
    'version',p.version,
    'updated_at',p.updated_at,
    'independently_verified',app_private.has_independent_verification('volunteer',p.user_id),
    'access_tier',tier,
    'redacted',not full_access,
    'withheld_fields',case when full_access then '[]'::jsonb
      else '["phone","address","union_council","references","photo"]'::jsonb end,
    'details',app_private.profile_details_projection(p.details,
      case when full_access then 'full' else 'recruitment' end),
    'photo_path',case when full_access then p.photo_path end,
    'photo_updated_at',case when full_access then p.photo_updated_at end,
    'review_note',case when tier in ('self','staff') then p.review_note end,
    'review_checks',case when tier in ('self','staff') then p.review_checks end
  );
end; $$;

revoke all on function public.search_volunteers(uuid,text,uuid,text,text,text,text,text,integer),
  public.get_volunteer_profile(uuid,uuid) from public,anon,authenticated;
grant execute on function public.search_volunteers(uuid,text,uuid,text,text,text,text,text,integer),
  public.get_volunteer_profile(uuid,uuid) to authenticated;

-- Photo bytes follow the same tiers: self, staff, or a full-tier
-- relationship with any organization the caller admins. Recruitment
-- (offered/pending) no longer unlocks the photo.
create or replace function app_private.profile_photo_access(path text, operation text) returns boolean
language plpgsql
stable
security definer
set search_path=''
as $$
 declare subject uuid; expected text;
 begin
   begin
     subject:=split_part(path,'/',1)::uuid;
   exception when others then
     return false;
   end;
   expected:=subject::text||'/profile';
   if path is distinct from expected then return false; end if;
   if operation='read' then
     return app_private.is_active() and (
       subject=auth.uid()
       or app_private.can_manage_volunteers()
       or exists(
         select 1 from public.organizations o
         where app_private.profile_access_tier(o.id,subject)='full'
       )
     );
   elsif operation in ('write','delete') then
     return subject=auth.uid()
       and app_private.is_active()
       and exists(select 1 from public.volunteer_profiles p where p.user_id=subject and p.status<>'suspended');
   end if;
   return false;
 end;
$$;

-- Direct table SELECT: detail-bearing columns (details, photo_path,
-- review fields) are RPC-only now. Authenticated keeps the
-- non-sensitive columns the analytics/reporting invoker functions and
-- status lists read; the profiles_read RLS policy still applies.
revoke all on public.volunteer_profiles from anon,authenticated;
grant select (user_id,status,geography_id,version,updated_at)
  on public.volunteer_profiles to authenticated;
