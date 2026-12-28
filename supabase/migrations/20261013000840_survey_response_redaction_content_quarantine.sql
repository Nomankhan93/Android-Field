-- Surveys HIGH fixes (complete surveys audit 2026-12-27, packages 1+2).
--
-- Package 1 (H-1): D10a exact-GPS governance reaches the survey response
-- read path. Reviewers no longer read raw answers/consent/identity_snapshot
-- or revision snapshots directly: column SELECT on those raw columns is
-- revoked from authenticated, and list/detail/revision reads go through
-- redacting security-definer RPCs. Exact GPS, identity and phone answers
-- (plus household birth dates, consent representative, identity snapshot)
-- are nulled/stripped unless the reader is the collector of record or is
-- D10a exact-authorized for the row (project manager of own project, area
-- focal inside assigned area, org capability grant, platform break-glass;
-- 00830 helpers). Exact reads by non-collectors write exact_gps_read_audit
-- rows. Consent-withdrawn semantics: non-collector reviewers keep row
-- metadata (id/status/version/timestamps, consent_withdrawn=true) but all
-- answer/consent/identity content is redacted, exact authorization does
-- not override withdrawal, and approval is blocked; the collector of
-- record retains own content for correction / re-consent handling.
--
-- Package 2 (H-2): quarantine becomes content-bound within what SQL can
-- honestly verify. A capture must be FINALIZED (storage object exists with
-- reserved size/mime, client-computed sha256 re-attested and matched to
-- the reservation pin, magic-byte mime claim recorded from client-side
-- byte inspection at staging) before manual release or scan pass; storage
-- INSERT is refused once a capture leaves the reserved state, so
-- reserve -> release -> upload-arbitrary-bytes fails at both steps.
-- Supabase SQL cannot read storage bytes, so the hash/magic-byte claims
-- remain client attestations: a malicious collector using the storage API
-- directly with a false hash claim is NOT detected server-side (documented
-- residual; manual reviewer release remains the scanner, eyes open).
-- Capture files bind single-use to one response/person at first save;
-- reuse in another response is refused. legacy_unscanned captures are no
-- longer approvable until a reviewer explicitly acknowledges and releases
-- them (object existence verified).

-- ================= Package 1: redaction helpers =================
create function app_private.survey_exact_level(p_project uuid,p_area uuid)
returns text language sql stable security definer set search_path='' as $$
  select case
    when app_private.exact_gps_access_level(p_project) is not null
      then app_private.exact_gps_access_level(p_project)
    when app_private.can_review_project_area(p_project,p_area)
         and not app_private.can_manage_project(p_project)
      then 'area_focal_person'
    else null end;
$$;

create function app_private.redact_survey_answers(p_questions jsonb,p_answers jsonb,p_exact boolean,p_withdrawn boolean)
returns jsonb language plpgsql stable set search_path='' as $$
declare q jsonb;v jsonb;result jsonb:='{}'::jsonb;member jsonb;members jsonb;
begin
  if p_withdrawn then return '{}'::jsonb; end if;
  if p_exact then return coalesce(p_answers,'{}'::jsonb); end if;
  for q in select value from jsonb_array_elements(coalesce(p_questions,'[]'::jsonb)) loop
    v:=p_answers->(q->>'id');
    if v is null then continue; end if;
    if q->>'type'='gps' and jsonb_typeof(v)='object' then
      v:=(v-'latitude'-'longitude')||jsonb_build_object('latitude',null,'longitude',null,'redacted',true);
    elsif q->>'type' in ('identity','phone') then
      v:='null'::jsonb;
    elsif q->>'type'='household' and jsonb_typeof(v)='array' then
      members:='[]'::jsonb;
      for member in select value from jsonb_array_elements(v) loop
        if jsonb_typeof(member)='object' then
          member:=(member-'birth_date')||jsonb_build_object('birth_date',null);
        end if;
        members:=members||jsonb_build_array(member);
      end loop;
      v:=members;
    end if;
    result:=result||jsonb_build_object(q->>'id',v);
  end loop;
  return result;
end;$$;

create function app_private.redact_survey_consent(p_consent jsonb,p_exact boolean,p_withdrawn boolean)
returns jsonb language sql stable set search_path='' as $$
  select case
    when p_withdrawn then jsonb_build_object('redacted',true,'consent_withdrawn',true)
    when p_exact then coalesce(p_consent,'{}'::jsonb)
    else (coalesce(p_consent,'{}'::jsonb)-'representative'-'relationship')
         ||jsonb_build_object('redacted',true)
  end;
$$;

create function app_private.redact_identity_snapshot(p_snapshot jsonb,p_exact boolean,p_withdrawn boolean)
returns jsonb language sql stable set search_path='' as $$
  select case
    when p_snapshot is null then null
    when p_withdrawn then jsonb_build_object('redacted',true,'consent_withdrawn',true)
    when p_exact then p_snapshot
    else jsonb_build_object('redacted',true,
           'source',p_snapshot->'source','recorded_at',p_snapshot->'recorded_at',
           'person',jsonb_build_object('full_name',p_snapshot#>'{person,full_name}'))
  end;
$$;

-- Whether answers carry unredacted sensitive content worth an audit row.
create function app_private.survey_answers_have_sensitive(p_questions jsonb,p_answers jsonb)
returns boolean language sql stable set search_path='' as $$
  select exists(
    select 1 from jsonb_array_elements(coalesce(p_questions,'[]'::jsonb)) q
    where q->>'type' in ('gps','identity','phone')
      and p_answers->(q->>'id') is not null
      and p_answers->(q->>'id')<>'null'::jsonb
      and not (q->>'type'='gps' and jsonb_typeof(p_answers->(q->>'id'))='object'
               and (p_answers->(q->>'id'))->>'latitude' is null)
  );
$$;

-- Build one redacted response payload; returns payload plus audit facts.
create function app_private.survey_response_payload(r public.survey_responses,p_questions jsonb)
returns jsonb language plpgsql stable security definer set search_path='' as $$
declare own boolean:=r.collector_id=auth.uid();
        withdrawn boolean:=app_private.survey_consent_withdrawn(r.person_id);
        level_name text:=case when own then null
                              else app_private.survey_exact_level(r.project_id,r.collection_geography_id) end;
        exact boolean:=own or (level_name is not null and not withdrawn);
begin
  return jsonb_build_object(
    'id',r.id,'project_id',r.project_id,'person_id',r.person_id,
    'collector_id',r.collector_id,'status',r.status,'version',r.version,
    'review_note',r.review_note,'reviewed_by',r.reviewed_by,
    'reviewed_at',r.reviewed_at,'created_at',r.created_at,
    'updated_at',r.updated_at,'governance_version',r.governance_version,
    'collection_geography_id',r.collection_geography_id,
    'answers',app_private.redact_survey_answers(p_questions,r.answers,exact,withdrawn and not own),
    'consent',app_private.redact_survey_consent(r.consent,exact,withdrawn and not own),
    'identity_snapshot',app_private.redact_identity_snapshot(r.identity_snapshot,exact,withdrawn and not own),
    'consent_withdrawn',withdrawn,
    'sensitive_redacted',not exact,
    'exact_access',exact and not own,
    '_audit_level',case when exact and not own
                          and app_private.survey_answers_have_sensitive(p_questions,r.answers)
                        then level_name end
  );
end;$$;

revoke all on function app_private.survey_exact_level(uuid,uuid),
  app_private.redact_survey_answers(jsonb,jsonb,boolean,boolean),
  app_private.redact_survey_consent(jsonb,boolean,boolean),
  app_private.redact_identity_snapshot(jsonb,boolean,boolean),
  app_private.survey_answers_have_sensitive(jsonb,jsonb),
  app_private.survey_response_payload(public.survey_responses,jsonb)
  from public,anon,authenticated;

-- Log exact reads grouped by access level, strip audit facts from payloads.
create function app_private.survey_log_exact_reads(p_project uuid,p_surface text,p_payloads jsonb)
returns jsonb language plpgsql security definer set search_path='' as $$
declare org uuid;grp record;result jsonb;
begin
  select organization_id into org from public.survey_projects where id=p_project;
  for grp in
    select x->>'_audit_level' level_name,count(*)::int n
    from jsonb_array_elements(p_payloads) x
    where x->>'_audit_level' is not null
    group by x->>'_audit_level'
  loop
    perform app_private.log_exact_gps_read(p_project,org,p_surface,grp.level_name,grp.n);
  end loop;
  select coalesce(jsonb_agg(x-'_audit_level' order by ord),'[]'::jsonb) into result
  from jsonb_array_elements(p_payloads) with ordinality as t(x,ord);
  return result;
end;$$;
revoke all on function app_private.survey_log_exact_reads(uuid,text,jsonb)
  from public,anon,authenticated;

create function public.survey_responses_page(
  p_project uuid,p_status text default null,p_page integer default 0,p_page_size integer default 50
) returns jsonb language plpgsql security definer set search_path='' as $$
declare questions jsonb;payloads jsonb;fetched integer;
begin
  if not app_private.is_active() or not app_private.can_read_project(p_project) then
    raise exception 'Project access required';end if;
  if p_status is not null and p_status not in ('draft','submitted','correction_required','approved','rejected') then
    raise exception 'Valid response status required';end if;
  if p_page is null or p_page not between 0 and 100000
     or p_page_size is null or p_page_size not between 1 and 50 then
    raise exception 'Valid page required';end if;
  select t.questions into questions
  from public.survey_projects p join public.survey_templates t on t.id=p.template_id
  where p.id=p_project;
  select coalesce(jsonb_agg(payload order by created_at desc,id),'[]'::jsonb),count(*)
    into payloads,fetched
  from (
    select app_private.survey_response_payload(r,questions) payload,r.created_at,r.id
    from public.survey_responses r
    where r.project_id=p_project
      and (p_status is null or r.status=p_status)
      and (r.collector_id=auth.uid()
           or app_private.can_review_project_area(r.project_id,r.collection_geography_id))
    order by r.created_at desc,r.id
    limit p_page_size+1 offset p_page*p_page_size
  ) page_rows;
  return jsonb_build_object(
    'rows',app_private.survey_log_exact_reads(p_project,'survey_response_list',
             coalesce((select jsonb_agg(x order by ord) from jsonb_array_elements(payloads)
                         with ordinality as t(x,ord) where ord<=p_page_size),'[]'::jsonb)),
    'page',p_page,'page_size',p_page_size,'has_more',fetched>p_page_size);
end;$$;

create function public.survey_response_detail(p_id uuid)
returns jsonb language plpgsql security definer set search_path='' as $$
declare r public.survey_responses;questions jsonb;payloads jsonb;
begin
  select * into r from public.survey_responses where id=p_id;
  if not found or not app_private.is_active()
     or not app_private.can_read_project(r.project_id)
     or not (r.collector_id=auth.uid()
             or app_private.can_review_project_area(r.project_id,r.collection_geography_id))
  then raise exception 'Response unavailable';end if;
  select t.questions into questions
  from public.survey_projects p join public.survey_templates t on t.id=p.template_id
  where p.id=r.project_id;
  payloads:=app_private.survey_log_exact_reads(r.project_id,'survey_response_detail',
    jsonb_build_array(app_private.survey_response_payload(r,questions)));
  return payloads->0;
end;$$;

create function public.survey_response_revisions_page(p_response uuid,p_limit integer default 50)
returns jsonb language plpgsql security definer set search_path='' as $$
declare r public.survey_responses;questions jsonb;own boolean;withdrawn boolean;
        level_name text;exact boolean;payloads jsonb;exact_rows integer:=0;
begin
  if p_limit is null or p_limit not between 1 and 50 then
    raise exception 'Valid revision limit required';end if;
  select * into r from public.survey_responses where id=p_response;
  if not found or not app_private.is_active()
     or not app_private.can_read_project(r.project_id)
     or not (r.collector_id=auth.uid()
             or app_private.can_review_project_area(r.project_id,r.collection_geography_id))
  then raise exception 'Response unavailable';end if;
  select t.questions into questions
  from public.survey_projects p join public.survey_templates t on t.id=p.template_id
  where p.id=r.project_id;
  own:=r.collector_id=auth.uid();
  withdrawn:=app_private.survey_consent_withdrawn(r.person_id);
  level_name:=case when own then null
                   else app_private.survey_exact_level(r.project_id,r.collection_geography_id) end;
  exact:=own or (level_name is not null and not withdrawn);
  select coalesce(jsonb_agg(jsonb_build_object(
           'response_id',rv.response_id,'version',rv.version,
           'actor_id',rv.actor_id,'recorded_at',rv.recorded_at,
           'snapshot',(rv.snapshot-'answers'-'consent'-'identity_snapshot')
             ||jsonb_build_object(
                 'answers',app_private.redact_survey_answers(questions,rv.snapshot->'answers',exact,withdrawn and not own),
                 'consent',app_private.redact_survey_consent(rv.snapshot->'consent',exact,withdrawn and not own),
                 'identity_snapshot',app_private.redact_identity_snapshot(rv.snapshot->'identity_snapshot',exact,withdrawn and not own),
                 'consent_withdrawn',withdrawn,'sensitive_redacted',not exact)
         ) order by rv.version desc),'[]'::jsonb),
         count(*) filter (where exact and not own
           and app_private.survey_answers_have_sensitive(questions,rv.snapshot->'answers'))
    into payloads,exact_rows
  from (select * from public.survey_response_revisions
        where response_id=p_response order by version desc limit p_limit) rv;
  if exact_rows>0 then
    perform app_private.log_exact_gps_read(r.project_id,
      (select organization_id from public.survey_projects where id=r.project_id),
      'survey_response_revisions',level_name,exact_rows);
  end if;
  return jsonb_build_object('rows',payloads,'consent_withdrawn',withdrawn,
                            'sensitive_redacted',not exact);
end;$$;

revoke all on function public.survey_responses_page(uuid,text,integer,integer),
  public.survey_response_detail(uuid),
  public.survey_response_revisions_page(uuid,integer)
  from public,anon;
grant execute on function public.survey_responses_page(uuid,text,integer,integer),
  public.survey_response_detail(uuid),
  public.survey_response_revisions_page(uuid,integer)
  to authenticated;

-- Direct raw-column reads end: metadata columns stay selectable under the
-- existing row policies (counts, queues, dashboards); answers, consent,
-- identity_snapshot and revision snapshots are RPC-only. Definer save /
-- download / review paths are unaffected.
revoke select on public.survey_responses from authenticated;
grant select (id,project_id,person_id,collector_id,status,version,review_note,
  reviewed_by,reviewed_at,created_at,updated_at,governance_version,
  collection_geography_id)
  on public.survey_responses to authenticated;
revoke select on public.survey_response_revisions from authenticated;
grant select (response_id,version,actor_id,recorded_at)
  on public.survey_response_revisions to authenticated;
revoke select on public.consent_ledger from authenticated;
grant select (id,subject_type,subject_id,organization_id,purpose,event_type,
  consent_version,capture_channel,actor_id,related_record_type,
  related_record_id,created_at)
  on public.consent_ledger to authenticated;

-- ================= Package 2: content-bound quarantine =================
alter table public.survey_capture_files
  add column content_state text not null default 'reserved'
    check (content_state in ('reserved','finalized','legacy')),
  add column finalized_at timestamptz,
  add column finalized_sha256 text
    check (finalized_sha256 is null or finalized_sha256 ~ '^[0-9a-f]{64}$'),
  add column magic_byte_mime text
    check (magic_byte_mime is null or magic_byte_mime in ('image/jpeg','image/png','application/pdf')),
  add column bound_response_id uuid references public.survey_responses(id),
  add column bound_person_id uuid references public.registry_persons(id),
  add column bound_at timestamptz,
  add column legacy_acknowledged_by uuid references public.accounts(id),
  add column legacy_acknowledged_at timestamptz;

-- Backfill from storage reality: an existing matching object means the
-- bytes arrived before this migration (finalized/legacy); a released or
-- scan-passed capture with NO object was released before upload and is
-- re-quarantined until bytes are finalized and re-released.
update public.survey_capture_files f set
  content_state=case
    when f.scan_status='legacy_unscanned' then 'legacy'
    when exists(select 1 from storage.objects o
                where o.bucket_id='survey-capture' and o.name=f.object_name
                  and (o.metadata->>'size')::bigint=f.size_bytes
                  and o.metadata->>'mimetype'=f.mime_type) then 'finalized'
    else 'reserved' end,
  finalized_sha256=case
    when f.scan_status<>'legacy_unscanned' and exists(
      select 1 from storage.objects o
      where o.bucket_id='survey-capture' and o.name=f.object_name
        and (o.metadata->>'size')::bigint=f.size_bytes
        and o.metadata->>'mimetype'=f.mime_type)
    then f.sha256_hash else null end;
update public.survey_capture_files
  set scan_status='pending',quarantine_released_at=null,
      quarantine_released_by=null,quarantine_release_reason=null,
      scanned_at=null,scanner=null
  where scan_status in ('pass','manual_release') and content_state='reserved';
-- Bind files already referenced by a response (single-use from now on).
update public.survey_capture_files f
  set bound_response_id=r.id,bound_person_id=r.person_id,bound_at=now()
  from public.survey_responses r
  where f.bound_response_id is null
    and exists(select 1 from jsonb_each_text(r.answers) a where a.value=f.id::text);

alter table public.survey_capture_quarantine_events
  drop constraint if exists survey_capture_quarantine_events_event_type_check;
alter table public.survey_capture_quarantine_events
  add constraint survey_capture_quarantine_events_event_type_check
  check (event_type in ('quarantined','scan_pass','scan_fail','manual_release',
                        'hash_mismatch','finalized','legacy_acknowledged'));
create index survey_capture_quarantine_events_capture
  on public.survey_capture_quarantine_events(capture_id,id);

-- Capture metadata stays selectable; raw consent JSON and the request
-- fingerprint do not.
revoke select on public.survey_capture_files from authenticated;
grant select (id,project_id,collector_id,question_id,object_name,filename,
  mime_type,size_bytes,created_at,collection_geography_id,sha256_hash,
  scan_status,scanned_at,scanner,hash_mismatch,quarantine_released_at,
  quarantine_released_by,quarantine_release_reason,content_state,
  finalized_at,finalized_sha256,magic_byte_mime,bound_response_id,
  bound_person_id,bound_at,legacy_acknowledged_by,legacy_acknowledged_at)
  on public.survey_capture_files to authenticated;

create function app_private.capture_object_exists(f public.survey_capture_files)
returns boolean language sql stable security definer set search_path='' as $$
  select exists(select 1 from storage.objects o
    where o.bucket_id='survey-capture' and o.name=f.object_name
      and (o.metadata->>'size')::bigint=f.size_bytes
      and o.metadata->>'mimetype'=f.mime_type);
$$;
revoke all on function app_private.capture_object_exists(public.survey_capture_files)
  from public,anon,authenticated;

-- Storage gate: bytes may be inserted only while reserved+pending and
-- unbound; reads require released/pass/legacy-acknowledged content that
-- actually arrived. Release-before-upload can no longer be followed by
-- an upload, because release itself now requires finalized content.
create or replace function app_private.can_access_capture_file(path text, writing boolean)
returns boolean language sql stable security definer set search_path='' as $$
  select exists (
    select 1 from public.survey_capture_files f
    where f.object_name = path
      and case
        when writing then
          f.collector_id = auth.uid() and app_private.can_collect(f.project_id)
          and f.content_state='reserved' and f.scan_status='pending'
          and f.bound_response_id is null
        else
          f.scan_status in ('pass','manual_release','legacy_unscanned')
          and f.content_state<>'reserved'
          and not f.hash_mismatch
          and (
            (f.collector_id = auth.uid() and app_private.can_read_project(f.project_id))
            or app_private.can_review_project_area(f.project_id, f.collection_geography_id)
          )
      end
  );
$$;

create or replace function public.authorize_survey_capture_view(p_id uuid) returns text
language plpgsql security definer set search_path='' as $$
declare f public.survey_capture_files;
begin
  select * into f from public.survey_capture_files where id=p_id;
  if not found or not app_private.is_active() or not (
       (f.collector_id=auth.uid() and app_private.can_read_project(f.project_id))
       or app_private.can_review_project_area(f.project_id,f.collection_geography_id))
  then raise exception 'Attachment unavailable'; end if;
  if f.scan_status in ('pending','fail') or f.hash_mismatch or f.content_state='reserved' then
    raise exception 'Attachment is quarantined pending scan or manual release';
  end if;
  insert into public.audit_events(actor_id,action,detail)
  values(auth.uid(),'survey_attachment_view_authorized',jsonb_build_object('id',p_id,'project',f.project_id,'scan_status',f.scan_status));
  return f.object_name;
end; $$;

-- Finalize: collector re-attests the sha256 of the staged bytes and the
-- magic-byte mime detected client-side at staging; the server verifies
-- the object exists with reserved size/mime and the hash matches the
-- reservation pin. SQL cannot read storage bytes -- this binds release
-- to an existing object and a consistent attestation, it does not prove
-- the bytes hash to the claim (documented residual).
create function public.finalize_survey_capture_file(
  p_id uuid,p_sha256 text,p_magic_mime text
) returns jsonb language plpgsql security definer set search_path='' as $$
declare f public.survey_capture_files;org uuid;
begin
  if p_sha256 is null or p_sha256 !~ '^[0-9a-f]{64}$' then
    raise exception 'Finalized hash must be a sha256 hex digest';end if;
  if p_magic_mime is null or p_magic_mime not in ('image/jpeg','image/png','application/pdf') then
    raise exception 'Magic-byte content type required';end if;
  select * into f from public.survey_capture_files where id=p_id for update;
  if not found or not app_private.is_active() or f.collector_id is distinct from auth.uid()
     or not app_private.can_read_project(f.project_id) then
    raise exception 'Attachment unavailable to this account';end if;
  if p_magic_mime<>f.mime_type then
    raise exception 'File content type does not match the reserved type';end if;
  if f.content_state='finalized' then
    if f.finalized_sha256 is distinct from p_sha256 then
      raise exception 'Attachment already finalized with different content';end if;
    return jsonb_build_object('finalized',true,'already_finalized',true,'scan_status',f.scan_status);
  end if;
  if f.content_state<>'reserved' or f.scan_status not in ('pending','fail') then
    raise exception 'Attachment is not awaiting finalization';end if;
  if not app_private.capture_object_exists(f) then
    raise exception 'Uploaded attachment object not found; upload bytes before finalizing';end if;
  select organization_id into org from public.survey_projects where id=f.project_id;
  if f.sha256_hash is not null and f.sha256_hash<>p_sha256 then
    update public.survey_capture_files
      set scan_status='fail',hash_mismatch=true where id=p_id;
    insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,sha256_hash)
    values(p_id,f.project_id,f.collector_id,auth.uid(),'hash_mismatch','fail',p_sha256);
    insert into public.audit_events(actor_id,organization_id,action,detail)
    values(auth.uid(),org,'survey_capture_quarantine_hash_mismatch',jsonb_build_object('id',p_id,'project',f.project_id,'stage','finalize'));
    return jsonb_build_object('finalized',false,'hash_mismatch',true,'scan_status','fail');
  end if;
  update public.survey_capture_files
    set content_state='finalized',finalized_at=now(),finalized_sha256=p_sha256,
        magic_byte_mime=p_magic_mime,sha256_hash=coalesce(sha256_hash,p_sha256)
    where id=p_id;
  insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,sha256_hash)
  values(p_id,f.project_id,f.collector_id,auth.uid(),'finalized',f.scan_status,p_sha256);
  insert into public.audit_events(actor_id,organization_id,action,detail)
  values(auth.uid(),org,'survey_capture_finalized',jsonb_build_object('id',p_id,'project',f.project_id));
  return jsonb_build_object('finalized',true,'already_finalized',false,'scan_status',f.scan_status);
end;$$;
revoke all on function public.finalize_survey_capture_file(uuid,text,text) from public,anon;
grant execute on function public.finalize_survey_capture_file(uuid,text,text) to authenticated;

-- Manual release now requires finalized content (or, for legacy captures,
-- explicit acknowledgement with a verified existing object). Manual
-- release remains the scanner: no scanning provider exists in repo.
drop function public.release_survey_capture_from_quarantine(uuid,text,text);
create function public.release_survey_capture_from_quarantine(
  p_id uuid,p_reason text,p_verified_sha256 text default null,
  p_acknowledge_legacy boolean default false
) returns jsonb language plpgsql security definer set search_path='' as $$
declare f public.survey_capture_files;org uuid;legacy boolean;
begin
 if p_reason is null or length(trim(p_reason)) not between 5 and 1000 then
  raise exception 'A release reason of at least 5 characters is required';end if;
 if p_verified_sha256 is not null and p_verified_sha256 !~ '^[0-9a-f]{64}$' then
  raise exception 'Verified hash must be a sha256 hex digest';end if;
 select * into f from public.survey_capture_files where id=p_id for update;
 legacy:=found and f.scan_status='legacy_unscanned';
 if not found or not (f.scan_status in ('pending','fail')
                      or (legacy and coalesce(p_acknowledge_legacy,false))) then
  raise exception 'Quarantined attachment not found';end if;
 if not app_private.is_active() or not app_private.can_review_project_area(f.project_id,f.collection_geography_id) then
  raise exception 'Project/area review permission required';end if;
 if f.collector_id=auth.uid() then
  raise exception 'Cannot release your own attachment from quarantine';end if;
 if not app_private.capture_object_exists(f) then
  raise exception 'Attachment content has not been uploaded; release requires finalized content';end if;
 if not legacy and f.content_state<>'finalized' then
  raise exception 'Attachment content is not finalized; release requires finalized content';end if;
 select organization_id into org from public.survey_projects where id=f.project_id;
 if p_verified_sha256 is not null and coalesce(f.finalized_sha256,f.sha256_hash) is not null
    and p_verified_sha256<>coalesce(f.finalized_sha256,f.sha256_hash) then
  update public.survey_capture_files set scan_status='fail',hash_mismatch=true where id=p_id;
  insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,reason,sha256_hash)
  values(p_id,f.project_id,f.collector_id,auth.uid(),'hash_mismatch','fail',trim(p_reason),p_verified_sha256);
  insert into public.audit_events(actor_id,organization_id,action,detail)
  values(auth.uid(),org,'survey_capture_quarantine_hash_mismatch',jsonb_build_object('id',p_id,'project',f.project_id));
  return jsonb_build_object('released',false,'hash_mismatch',true,'scan_status','fail');
 end if;
 if f.hash_mismatch and (p_verified_sha256 is null or f.sha256_hash is null or p_verified_sha256<>f.sha256_hash) then
  return jsonb_build_object('released',false,'hash_mismatch',true,'scan_status',f.scan_status);
 end if;
 update public.survey_capture_files
    set scan_status='manual_release',hash_mismatch=false,
        quarantine_released_at=now(),quarantine_released_by=auth.uid(),
        quarantine_release_reason=trim(p_reason),
        legacy_acknowledged_by=case when legacy then auth.uid() else legacy_acknowledged_by end,
        legacy_acknowledged_at=case when legacy then now() else legacy_acknowledged_at end
  where id=p_id;
 insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,reason,sha256_hash)
 values(p_id,f.project_id,f.collector_id,auth.uid(),
        case when legacy then 'legacy_acknowledged' else 'manual_release' end,
        'manual_release',trim(p_reason),coalesce(f.finalized_sha256,f.sha256_hash));
 insert into public.audit_events(actor_id,organization_id,action,detail)
 values(auth.uid(),org,
        case when legacy then 'survey_capture_legacy_acknowledged'
             else 'survey_capture_quarantine_manual_release' end,
        jsonb_build_object('id',p_id,'project',f.project_id,'reason',trim(p_reason)));
 return jsonb_build_object('released',true,'hash_mismatch',false,'scan_status','manual_release','legacy_acknowledged',legacy);
end;$$;
revoke all on function public.release_survey_capture_from_quarantine(uuid,text,text,boolean) from public,anon;
grant execute on function public.release_survey_capture_from_quarantine(uuid,text,text,boolean) to authenticated;

-- Scanner entry point: pass requires finalized content and a scanner-
-- computed hash matching the pin/finalized attestation.
create or replace function public.record_survey_capture_scan_result(p_id uuid,p_result text,p_scanner text,p_sha256 text default null)
returns jsonb language plpgsql security definer set search_path='' as $$
declare f public.survey_capture_files;v_mismatch boolean:=false;org uuid;
begin
 if p_result not in ('pass','fail') then raise exception 'Scan result must be pass or fail';end if;
 if p_scanner is null or length(trim(p_scanner)) not between 1 and 100 then raise exception 'Scanner identifier is required';end if;
 if p_sha256 is not null and p_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'Scanned hash must be a sha256 hex digest';end if;
 select * into f from public.survey_capture_files where id=p_id for update;
 if not found or f.scan_status not in ('pending','fail') then raise exception 'Quarantined attachment not found';end if;
 if f.content_state<>'finalized' or not app_private.capture_object_exists(f) then
  raise exception 'Attachment content is not finalized; scan requires finalized content';end if;
 select organization_id into org from public.survey_projects where id=f.project_id;
 v_mismatch:=p_sha256 is not null and coalesce(f.finalized_sha256,f.sha256_hash) is not null
             and p_sha256<>coalesce(f.finalized_sha256,f.sha256_hash);
 if p_result='pass' and p_sha256 is null then
  raise exception 'Scan pass requires the scanner-computed hash';end if;
 if p_result='pass' and not v_mismatch and not (f.hash_mismatch and p_sha256 is null) then
  update public.survey_capture_files set scan_status='pass',scanned_at=now(),scanner=trim(p_scanner),
    hash_mismatch=case when p_sha256 is not null then false else hash_mismatch end where id=p_id;
  insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,scanner,sha256_hash)
  values(p_id,f.project_id,f.collector_id,null,'scan_pass','pass',trim(p_scanner),coalesce(p_sha256,f.sha256_hash));
  insert into public.audit_events(actor_id,organization_id,action,detail)
  values(null,org,'survey_capture_quarantine_scan_pass',jsonb_build_object('id',p_id,'project',f.project_id,'scanner',trim(p_scanner)));
  return jsonb_build_object('released',true,'hash_mismatch',false,'scan_status','pass');
 end if;
 update public.survey_capture_files set scan_status='fail',scanned_at=now(),scanner=trim(p_scanner),
   hash_mismatch=hash_mismatch or v_mismatch where id=p_id;
 insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,scanner,sha256_hash)
 values(p_id,f.project_id,f.collector_id,null,case when v_mismatch then 'hash_mismatch' else 'scan_fail' end,'fail',trim(p_scanner),coalesce(p_sha256,f.sha256_hash));
 insert into public.audit_events(actor_id,organization_id,action,detail)
 values(null,org,'survey_capture_quarantine_scan_fail',jsonb_build_object('id',p_id,'project',f.project_id,'scanner',trim(p_scanner),'hash_mismatch',v_mismatch));
 return jsonb_build_object('released',false,'hash_mismatch',v_mismatch,'scan_status','fail');
end;$$;
revoke all on function public.record_survey_capture_scan_result(uuid,text,text,text) from public,anon,authenticated;
grant execute on function public.record_survey_capture_scan_result(uuid,text,text,text) to service_role;

-- Approval gate: quarantined, unfinalized or unacknowledged-legacy
-- evidence blocks approval; withdrawn consent blocks approval too.
-- Correction/rejection stay available.
create or replace function public.review_survey_response(p_id uuid,p_status text,p_note text,p_version integer)
returns void language plpgsql security definer set search_path='' as $$
declare r public.survey_responses;org uuid;
begin
  select * into r from public.survey_responses where id=p_id for update;
  if not found or not app_private.can_review_project_area(r.project_id,r.collection_geography_id) then raise exception 'Project/area review permission required';end if;
  if r.collector_id=auth.uid() then raise exception 'Cannot review your own survey';end if;
  if r.status<>'submitted' or r.version is distinct from p_version then raise exception 'Only current submitted responses can be reviewed';end if;
  if p_status is null or p_status not in ('approved','correction_required','rejected') or p_note is null or length(trim(p_note)) not between 3 and 2000 then raise exception 'Review decision and note required';end if;
  if p_status='approved' and app_private.survey_consent_withdrawn(r.person_id)
  then raise exception 'Consent for this response has been withdrawn; approval is blocked';end if;
  if p_status='approved' and exists(
    select 1 from jsonb_each_text(r.answers) a
    join public.survey_capture_files f on f.id::text=a.value and f.project_id=r.project_id
    where f.scan_status in ('pending','fail','legacy_unscanned')
       or f.hash_mismatch or f.content_state='reserved')
  then raise exception 'Attachment evidence is quarantined pending scan or manual release';end if;
  update public.survey_responses set status=p_status,review_note=trim(p_note),reviewed_by=auth.uid(),reviewed_at=now(),version=version+1,updated_at=now() where id=p_id;
  select organization_id into org from public.survey_projects where id=r.project_id;
  insert into public.audit_events(actor_id,organization_id,action,detail)
  values(auth.uid(),org,'survey_response_reviewed',jsonb_build_object('id',p_id,'status',p_status,'previous_version',p_version,'collection_geography',r.collection_geography_id));
  insert into public.notifications(user_id,title,body,event_type,category,priority,action_page,action_label,organization_id,project_id,source_kind,source_ref)
  values(r.collector_id,'Survey review','A response was reviewed. Open its survey project for feedback.',
    'survey_response_'||p_status,'survey',case when p_status='correction_required' then 'high' else 'normal' end,'Survey projects','Open response',org,r.project_id,'survey_response',r.id::text);
end;$$;

-- Single-use binding inside save: a capture referenced by a response is
-- bound to that response/person at first save; referencing it from a
-- different response (or for a different person) is refused. Re-saving
-- the same response (draft edit, correction, offline replay) keeps the
-- binding. This replaces the 00820 save body with binding checks added.
create or replace function app_private.save_survey_response_v21(p_id uuid,p_project uuid,p_person uuid,p_household uuid,p_name text,p_birth date,p_household_label text,p_answers jsonb,p_consent jsonb,p_submit boolean,p_version integer) returns uuid language plpgsql security definer set search_path='' as $$
 declare proj public.survey_projects;old public.survey_responses;questions jsonb;q jsonb;value jsonb;pid uuid;hid uuid;result uuid;born date;cons jsonb;
 begin
 select * into proj from public.survey_projects where id=p_project for update;
 if not app_private.can_collect(p_project) then raise exception 'Active assignment within project dates required';end if;
 if p_submit is null or p_answers is null or jsonb_typeof(p_answers)<>'object' or octet_length(p_answers::text)>100000 or p_consent is null or jsonb_typeof(p_consent)<>'object' or octet_length(p_consent::text)>5000 then raise exception 'Invalid answers or consent';end if;
 select t.questions into questions from public.survey_templates t where t.id=proj.template_id;
 perform app_private.validate_capture_answers(questions,p_answers,p_submit,p_project);
 -- Single-use: referenced captures must be unbound or bound to this response.
 if exists(select 1 from jsonb_each_text(p_answers) a
   join public.survey_capture_files f on f.id::text=a.value
   where f.bound_response_id is not null and f.bound_response_id is distinct from p_id)
 then raise exception 'Attachment is already bound to another response and cannot be reused';end if;
 if p_id is not null then
 select * into old from public.survey_responses where id=p_id and project_id=p_project and collector_id=auth.uid() for update;
 if not found or old.version is distinct from p_version or old.status not in ('draft','correction_required') then raise exception 'Response changed or locked. Reload.';end if;
 pid:=old.person_id;select birth_date into born from public.registry_persons where id=pid;
 else
 if p_version is distinct from 0 then raise exception 'New response requires version zero';end if;
 if p_person is not null then
 select id,household_id,birth_date into pid,hid,born from public.registry_persons where id=p_person and project_id=p_project and app_private.can_read_person(id);
 if not found then raise exception 'Person unavailable in this project';end if;
 else
 if p_name is null or length(trim(p_name)) not between 2 and 200 or (p_birth is not null and p_birth>(now() at time zone 'UTC')::date) then raise exception 'Person name and valid birth date required';end if;
 born:=p_birth;
 end if;
 end if;
 if pid is not null and exists(select 1 from jsonb_each_text(p_answers) a
   join public.survey_capture_files f on f.id::text=a.value
   where f.bound_person_id is not null and f.bound_person_id is distinct from pid)
 then raise exception 'Attachment is already bound to another person and cannot be reused';end if;
 if p_consent->'agreed' is distinct from 'true'::jsonb or coalesce(p_consent->>'method','') not in ('verbal','written') then raise exception 'Record informed consent before saving personal information';end if;
 if (born is null or born>((now() at time zone 'UTC')::date-interval '18 years')::date or exists(select 1 from jsonb_array_elements(questions) qq cross join lateral jsonb_array_elements(case when qq->>'type'='household' and jsonb_typeof(p_answers->(qq->>'id'))='array' then p_answers->(qq->>'id') else '[]'::jsonb end) mm where nullif(mm->>'birth_date','') is null or (mm->>'birth_date')::date>((now() at time zone 'UTC')::date-interval '18 years')::date)) and (length(trim(coalesce(p_consent->>'representative','')))<2 or length(trim(coalesce(p_consent->>'relationship','')))<2) then raise exception 'Guardian/representative and relationship required for minors or unknown age';end if;
 cons:=jsonb_build_object('agreed',true,'method',p_consent->>'method','representative',left(coalesce(p_consent->>'representative',''),200),'relationship',left(coalesce(p_consent->>'relationship',''),100),'consent_version',proj.consent_version,'notice',proj.consent_notice,'purpose',proj.purpose,'organization_id',proj.organization_id,'collector_id',auth.uid(),'recorded_at',now());
 if p_id is null and pid is null then
 if p_household is not null then
 select id into hid from public.registry_households h where h.id=p_household and h.project_id=p_project and (app_private.can_review_survey(p_project) or exists(select 1 from public.registry_persons per where per.household_id=h.id and app_private.can_read_person(per.id)));
 if not found then raise exception 'Household unavailable in this project';end if;
 else
 if p_household_label is null or length(trim(p_household_label)) not between 2 and 200 then raise exception 'Household label required';end if;
 insert into public.registry_households(project_id,label,geography_id,created_by) values(p_project,trim(p_household_label),proj.geography_id,auth.uid()) returning id into hid;
 end if;
 insert into public.registry_persons(project_id,household_id,full_name,birth_date,created_by) values(p_project,hid,trim(p_name),born,auth.uid()) returning id into pid;
 end if;
 if p_id is null then
 insert into public.survey_responses(project_id,person_id,collector_id,answers,consent,status) values(p_project,pid,auth.uid(),p_answers,cons,case when p_submit then 'submitted' else 'draft' end) returning id into result;
 else
 result:=p_id;update public.survey_responses set answers=p_answers,consent=cons,status=case when p_submit then 'submitted' else 'draft' end,version=version+1,updated_at=now(),review_note='',reviewed_by=null,reviewed_at=null where id=p_id;
 end if;
 -- Bind referenced captures single-use to this response/person.
 update public.survey_capture_files f
   set bound_response_id=result,bound_person_id=pid,bound_at=coalesce(f.bound_at,now())
   where f.bound_response_id is null
     and exists(select 1 from jsonb_each_text(p_answers) a where a.value=f.id::text);
 if not exists(select 1 from public.consent_ledger cl where cl.subject_type='beneficiary' and cl.subject_id=pid and cl.purpose='survey_participation' and cl.event_type='granted' and cl.consent_version=proj.consent_version and cl.related_record_id=result
   and not exists(select 1 from public.consent_ledger w where w.subject_type='beneficiary' and w.subject_id=pid and w.purpose='survey_participation' and w.event_type='withdrawn' and w.id>cl.id)) then
  insert into public.consent_ledger(subject_type,subject_id,organization_id,purpose,event_type,consent_version,capture_channel,actor_id,related_record_type,related_record_id,detail)
  values('beneficiary',pid,proj.organization_id,'survey_participation','granted',proj.consent_version,'survey_form',auth.uid(),'survey_response',result,
   jsonb_build_object('project_id',p_project,'template_id',proj.template_id,'method',cons->>'method','guardian_recorded',length(coalesce(cons->>'representative',''))>=2,'governance_version',proj.governance_version,'submitted',p_submit));
 end if;
 insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),proj.organization_id,'survey_response_saved',jsonb_build_object('id',result,'project',p_project,'submitted',p_submit,'previous_version',p_version));return result;
 end;$$;
