-- 00880: consent-ledger hardening + org-document delete stuck-state fix.
-- External-audit fix-now package (review: consent timestamp forgery was
-- sharper than claimed). Real GPS/ID/money remain OFF; retention
-- scheduling remains unscheduled and must not start before this lands.
--
-- Consent: authenticated held table-level INSERT, so a direct insert could
-- supply created_at (future-dated granted defeats later withdrawal;
-- backdated withdrawn defeats the 1-year proof period), unbounded detail,
-- and arbitrary organization_id; the insert policy also kept a bare
-- is_admin() branch (any subject/purpose). Fixes:
--  1. Column-scoped INSERT grant: created_at/detail/id are server-filled
--     for direct inserts (supplying them fails closed). Definer RPC
--     writers (survey grant/withdrawal) run as owner and are unaffected;
--     service_role keeps grant-all as the deliberate backfill path.
--  2. Insert policy without the bare admin branch; account-self rows must
--     be organization/related-record free. Beneficiary rows come only
--     from definer RPCs. Admin-recorded consent, if ever needed, must be
--     a definer RPC with reason + audit, not a policy branch.
--  3. detail bounded (object, <=4KiB) and organization-subject coherence
--     for every writer incl. definer/service paths.
--  4. Latest-event ordering is append order (id) in the GPS/survey
--     helpers and retention, neutralizing any legacy dated rows.
--  5. Retention grouping is organization-scoped.
--
-- Org documents: any org-settings user could begin a delete but only the
-- uploader could remove the storage object, stranding the document in
-- 'deleting' (departed uploader = permanent). Delete access is split
-- from upload access, begin is idempotent, and begin/finish are audited.

-- 1. Column-scoped direct INSERT.
revoke insert on public.consent_ledger from authenticated;
grant insert (subject_type, subject_id, organization_id, purpose, event_type,
  consent_version, capture_channel, actor_id, related_record_type,
  related_record_id)
  on public.consent_ledger to authenticated;

-- 2. Insert policy: no bare admin forge branch.
drop policy consent_ledger_insert on public.consent_ledger;
create policy consent_ledger_insert on public.consent_ledger
  for insert to authenticated
  with check (app_private.is_active() and actor_id = auth.uid() and (
    (subject_type = 'account' and subject_id = auth.uid()
      and purpose not in ('survey_participation','project_policy')
      and organization_id is null
      and related_record_type is null and related_record_id is null)
    or (subject_type = 'organization' and subject_id = organization_id
        and organization_id is not null and app_private.ngo_admin(organization_id))
  ));

-- 3. Bounds for every writer.
alter table public.consent_ledger
  add constraint consent_ledger_detail_bound
  check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 4096)
  not valid;
alter table public.consent_ledger validate constraint consent_ledger_detail_bound;
alter table public.consent_ledger
  add constraint consent_ledger_org_coherence
  check (subject_type <> 'organization' or organization_id = subject_id)
  not valid;
alter table public.consent_ledger validate constraint consent_ledger_org_coherence;

-- 4. Latest event = append order (id), never caller-influenced timestamps.
create or replace function app_private.gps_consent_withdrawn(p_user uuid) returns boolean
language sql stable security definer set search_path='' as $$
  select coalesce((select event_type='withdrawn' from public.consent_ledger
    where subject_type='account' and subject_id=p_user and purpose='gps_attendance'
    order by id desc limit 1),false);
$$;
create or replace function app_private.survey_consent_withdrawn(p_person uuid) returns boolean
language sql stable security definer set search_path='' as $$
  select p_person is not null and coalesce((select event_type='withdrawn'
    from public.consent_ledger
    where subject_type='beneficiary' and subject_id=p_person
      and purpose='survey_participation'
    order by id desc limit 1),false);
$$;
revoke all on function app_private.gps_consent_withdrawn(uuid),app_private.survey_consent_withdrawn(uuid)
  from public,anon,authenticated;

-- 5. Retention: organization-scoped consent grouping (body is 00830's
--    with only the consent block changed).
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

  -- Consent records: whole subject+purpose+organization history eligible
  -- 1 year after its latest event (append order, id) is a withdrawal.
  -- Active consent is never deleted; one org's withdrawal never ages
  -- another org's history for the same subject.
  select coalesce(array_agg(id), '{}') into v_big_ids from (
    select c.id from public.consent_ledger c
     where exists (
       select 1 from (
         select distinct on (subject_type, subject_id, purpose, organization_id)
                subject_type, subject_id, purpose, organization_id, event_type, created_at
           from public.consent_ledger
          order by subject_type, subject_id, purpose, organization_id, id desc
       ) latest
        where latest.subject_type = c.subject_type
          and latest.subject_id = c.subject_id
          and latest.purpose = c.purpose
          and latest.organization_id is not distinct from c.organization_id
          and latest.event_type = 'withdrawn'
          and latest.created_at < p_now - interval '1 year')
       and not exists (
         select 1 from public.legal_holds h where h.released_at is null and (
           h.scope_type = 'global'
           or (h.scope_type = 'consent_subject' and h.scope_id = c.subject_id)
           or (h.scope_type = 'account' and c.subject_type = 'account' and h.scope_id = c.subject_id)
           or (h.scope_type = 'organization' and c.organization_id is not null and h.scope_id = c.organization_id)))
     order by c.id limit p_batch_limit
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

-- Org-document delete: split delete access from upload access. The shared
-- org_document_access(name,true) also gates storage INSERT, so widening it
-- would let any org-settings user replace bytes at a deleting path.
create function app_private.org_document_delete_access(p_path text)
returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.organization_compliance_documents d
   where d.object_path=p_path and d.state='deleting'
     and app_private.org_settings_access(d.organization_id));
$$;
revoke all on function app_private.org_document_delete_access(text)
  from public,anon;
-- Storage RLS policy expressions run as the querying role, so authenticated
-- needs EXECUTE (boolean only, gated by org-settings access inside).
grant execute on function app_private.org_document_delete_access(text) to authenticated;
drop policy if exists org_compliance_storage_delete on storage.objects;
create policy org_compliance_storage_delete on storage.objects for delete to authenticated
 using(bucket_id='fieldlance-org-compliance'
   and app_private.org_document_delete_access(name));
-- DELETE ... WHERE bucket_id/name also needs SELECT visibility of the row;
-- the read policy hides 'deleting' documents, which silently made every
-- storage delete affect 0 rows. This narrow visibility policy only exposes
-- rows already in 'deleting' to org-settings users (download RPCs still
-- refuse non-ready documents).
drop policy if exists org_compliance_storage_delete_visibility on storage.objects;
create policy org_compliance_storage_delete_visibility on storage.objects
 for select to authenticated
 using(bucket_id='fieldlance-org-compliance'
   and app_private.org_document_delete_access(name));

create or replace function public.begin_organization_document_delete(p_id uuid)
returns text language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;begin
 select * into d from public.organization_compliance_documents where id=p_id for update;
 if not found or d.state='deleted' or not app_private.org_settings_access(d.organization_id) then raise exception 'Organization document not found';end if;
 if d.state='deleting' then return d.object_path;end if;
 update public.organization_compliance_documents set state='deleting',version=version+1 where id=p_id;
 insert into public.audit_events(actor_id,organization_id,action,detail)
 values(auth.uid(),d.organization_id,'organization_document_delete_started',
   jsonb_build_object('document',p_id,'uploaded_by',d.uploaded_by,'previous_state',d.state,'review_status',d.review_status));
 return d.object_path;
end;$$;
create or replace function public.finish_organization_document_delete(p_id uuid)
returns void language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;begin
 select * into d from public.organization_compliance_documents where id=p_id for update;
 if not found or d.state<>'deleting' or not app_private.org_settings_access(d.organization_id) then raise exception 'Deleting organization document not found';end if;
 if exists(select 1 from storage.objects where bucket_id='fieldlance-org-compliance' and name=d.object_path) then raise exception 'Remove stored file before completing document removal';end if;
 update public.organization_compliance_documents set state='deleted',version=version+1 where id=p_id;
 insert into public.audit_events(actor_id,organization_id,action,detail)
 values(auth.uid(),d.organization_id,'organization_document_deleted',
   jsonb_build_object('document',p_id,'uploaded_by',d.uploaded_by,'review_status',d.review_status));
end;$$;
revoke all on function public.begin_organization_document_delete(uuid),
  public.finish_organization_document_delete(uuid) from public,anon,authenticated;
grant execute on function public.begin_organization_document_delete(uuid),
  public.finish_organization_document_delete(uuid) to authenticated;
