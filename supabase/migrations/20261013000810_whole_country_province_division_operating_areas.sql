-- Whole-country / whole-province / whole-division operating areas
-- (owner decisions 2026-12-27): an organization may operate anywhere, so
-- stopping at Country, Province or Division is a complete operating-area
-- choice with no narrower selection required.
--
-- Model: explicit kinds end to end. The stored operating_area_ids /
-- organization_areas geography id is the country/province/division node
-- itself; coverage is ancestry-based (a stored area covers itself and
-- every descendant), with the country node covering the whole hierarchy.
-- Consumer audit found no exact-id matching consumer of
-- organization_areas (only the two save RPCs below, the approval copy in
-- review_partner_ngo_application, and display/edit captions), so explicit
-- storage is safe and preserves intent; expanding to constituent district
-- ids would lose the whole-area meaning and go stale as districts change.
--
-- Country node: no country level existed (provinces are roots). Pakistan
-- is seeded as a standalone root instead of reparenting provinces, which
-- would change every geography path/caption and province-root assumption.
-- It is a system node: save_geography/geo_rank are unchanged, so it cannot
-- be created, moved or deactivated through geography admin.
--
-- This migration only widens validation and seeds the country node. It
-- does not touch existing operating areas, Auth, scheduling, GPS or money.

alter table public.geographies drop constraint if exists geographies_kind_check;
alter table public.geographies add constraint geographies_kind_check
  check(kind in ('country','province','division','district','taluka','uc','village','ward'));

insert into public.geographies(parent_id,kind,name,code,source_note,active)
values(null,'country','Pakistan','PKREF-PK','Whole-country operating area root; owner decision 2026-12-27',true)
on conflict(code) do update set parent_id=null,kind='country',name='Pakistan',active=true;

create or replace function public.save_partner_ngo_application(
 p_id uuid,
 p_data jsonb,
 p_areas uuid[],
 p_programs text[],
 p_version integer
) returns uuid
language plpgsql security definer set search_path='' as $$
declare
 a public.partner_ngo_applications;
 result uuid;
 label text;
begin
 if not app_private.is_active() then raise exception 'Active account required'; end if;
 if p_data is null or jsonb_typeof(p_data)<>'object' or octet_length(p_data::text)>20000 then raise exception 'Invalid or oversized NGO application'; end if;
 if p_areas is null or p_programs is null or cardinality(p_areas)>100 or cardinality(p_programs)>50 then raise exception 'Maximum 100 operating areas and 50 programs'; end if;
 if exists(select 1 from unnest(p_areas) g where not exists(
   select 1 from public.geographies x where x.id=g and x.kind in ('country','province','division','district','taluka','uc','village','ward') and app_private.geo_active(x.id)
 )) then raise exception 'Choose active whole-country, province, division, district, taluka, union council, village or ward operating areas'; end if;
 foreach label in array p_programs loop
  if label is null or length(trim(label)) not between 2 and 100 then raise exception 'Program names need 2 to 100 characters'; end if;
 end loop;
 if length(coalesce(p_data->>'organization_name',''))>200
    or length(coalesce(p_data->>'registration_number',''))>100
    or length(coalesce(p_data->>'legal_type',''))>120
    or length(coalesce(p_data->>'representative_name',''))>200
    or length(coalesce(p_data->>'representative_title',''))>120
    or length(coalesce(p_data->>'email',''))>320
    or length(coalesce(p_data->>'phone',''))>40
    or length(coalesce(p_data->>'address',''))>1000
    or length(coalesce(p_data->>'website',''))>500 then
  raise exception 'One or more NGO application fields are too long';
 end if;
 if p_id is null then
  if exists(select 1 from public.partner_ngo_applications where applicant_user_id=auth.uid() and status in ('draft','submitted','changes_requested')) then
   raise exception 'An open NGO application already exists';
  end if;
  insert into public.partner_ngo_applications(
   applicant_user_id,organization_name,registration_number,legal_type,representative_name,representative_title,email,phone,address,website,operating_area_ids,program_names
  ) values(
   auth.uid(),trim(coalesce(p_data->>'organization_name','')),trim(coalesce(p_data->>'registration_number','')),
   trim(coalesce(p_data->>'legal_type','')),trim(coalesce(p_data->>'representative_name','')),trim(coalesce(p_data->>'representative_title','')),
   lower(trim(coalesce(p_data->>'email',''))),trim(coalesce(p_data->>'phone','')),trim(coalesce(p_data->>'address','')),
   trim(coalesce(p_data->>'website','')),coalesce((select array_agg(distinct x) from unnest(p_areas) x),'{}'::uuid[]),
   coalesce((select array_agg(distinct trim(x) order by trim(x)) from unnest(p_programs) x),'{}'::text[])
  ) returning id into result;
 else
  select * into a from public.partner_ngo_applications where id=p_id and applicant_user_id=auth.uid() for update;
  if not found then raise exception 'NGO application not found'; end if;
  if a.status not in ('draft','changes_requested') then raise exception 'Only a draft or changes-requested application can be edited'; end if;
  if a.version is distinct from p_version then raise exception 'NGO application changed. Reload before saving.'; end if;
  update public.partner_ngo_applications set
   organization_name=trim(coalesce(p_data->>'organization_name','')),
   registration_number=trim(coalesce(p_data->>'registration_number','')),
   legal_type=trim(coalesce(p_data->>'legal_type','')),
   representative_name=trim(coalesce(p_data->>'representative_name','')),
   representative_title=trim(coalesce(p_data->>'representative_title','')),
   email=lower(trim(coalesce(p_data->>'email',''))),phone=trim(coalesce(p_data->>'phone','')),
   address=trim(coalesce(p_data->>'address','')),website=trim(coalesce(p_data->>'website','')),
   operating_area_ids=coalesce((select array_agg(distinct x) from unnest(p_areas) x),'{}'::uuid[]),
   program_names=coalesce((select array_agg(distinct trim(x) order by trim(x)) from unnest(p_programs) x),'{}'::text[]),
   review_note='',reviewed_by=null,reviewed_at=null,updated_at=now(),version=version+1
  where id=p_id returning id into result;
 end if;
 insert into public.audit_events(actor_id,subject_id,action,detail)
 values(auth.uid(),auth.uid(),'partner_ngo_application_saved',jsonb_build_object('application',result));
 return result;
end;
$$;

create or replace function public.save_ngo_operations(p_org uuid,p_areas uuid[],p_programs text[],p_version integer) returns void language plpgsql security definer set search_path='' as $$
 declare v integer; label text;
 begin
 if not app_private.org_settings_access(p_org) then raise exception 'NGO management permission required'; end if;
 if p_areas is null or p_programs is null or cardinality(p_areas)>100 or cardinality(p_programs)>50 then raise exception 'Maximum 100 areas and 50 programs'; end if;
 select operations_version into v from public.organizations where id=p_org for update;
 if not found then raise exception 'Organization not found'; end if;
 if v is distinct from p_version then raise exception 'Operations changed. Reload before saving.'; end if;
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

revoke all on function public.save_partner_ngo_application(uuid,jsonb,uuid[],text[],integer),public.save_ngo_operations(uuid,uuid[],text[],integer) from public,anon,authenticated;
grant execute on function public.save_partner_ngo_application(uuid,jsonb,uuid[],text[],integer),public.save_ngo_operations(uuid,uuid[],text[],integer) to authenticated;
