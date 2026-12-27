-- H1+H2 (survey templates audit 2026-12-27): survey photo/document
-- capture enters document quarantine; survey consent enters the consent
-- ledger; ledger direct-insert is tightened.
--
-- H1 mirrors the 00780 volunteer-document model on survey_capture_files
-- (parallel columns/events/RPCs; 00780 objects untouched because survey
-- authorization is project/area-scoped, not owner/volunteer-manager).
-- Every NEW reservation is quarantined (scan_status='pending') whether
-- or not the client pinned a hash, so omitting the hash cannot bypass.
-- Existing captures grandfather as 'legacy_unscanned' (00780 precedent),
-- labelled in UI, still downloadable. Download/view is blocked at the
-- storage policy (authoritative), the authorize RPC (explicit error),
-- and the UI. Save/submit still accepts quarantined evidence (offline
-- field workflow must not wait on scan); APPROVAL is blocked while any
-- referenced capture is pending/fail/hash-mismatched.
--
-- H2: save_survey_response writes a beneficiary 'survey_participation'
-- grant to consent_ledger (version pinned to project consent_version,
-- guardian rule unchanged); withdraw_survey_consent appends withdrawal;
-- direct ledger INSERT no longer lets any active user forge beneficiary
-- history. Existing responses are never silently deleted on withdrawal;
-- withdrawal stops reliance on that consent and a later agreed save is
-- a recorded re-consent.

-- ============ H1: quarantine columns on survey_capture_files ============
alter table public.survey_capture_files
  add column sha256_hash text check (sha256_hash is null or sha256_hash ~ '^[0-9a-f]{64}$'),
  add column scan_status text not null default 'legacy_unscanned'
    check (scan_status in ('pending','pass','fail','manual_release','legacy_unscanned')),
  add column scanned_at timestamptz,
  add column scanner text check (scanner is null or length(scanner) between 1 and 100),
  add column hash_mismatch boolean not null default false,
  add column quarantine_released_at timestamptz,
  add column quarantine_released_by uuid references public.accounts(id),
  add column quarantine_release_reason text
    check (quarantine_release_reason is null or length(quarantine_release_reason) between 5 and 1000);
create index survey_capture_files_quarantined
  on public.survey_capture_files(project_id) where scan_status in ('pending','fail');

create table public.survey_capture_quarantine_events (
  id bigint generated always as identity primary key,
  capture_id uuid not null references public.survey_capture_files(id),
  project_id uuid not null references public.survey_projects(id),
  collector_id uuid not null references public.accounts(id),
  actor_id uuid references public.accounts(id),
  event_type text not null check (event_type in ('quarantined','scan_pass','scan_fail','manual_release','hash_mismatch')),
  scan_status text,
  scanner text,
  reason text,
  sha256_hash text,
  created_at timestamptz not null default now()
);
alter table public.survey_capture_quarantine_events enable row level security;
create policy survey_capture_quarantine_events_read
  on public.survey_capture_quarantine_events for select to authenticated
  using (app_private.is_active() and (
    collector_id = auth.uid()
    or exists (select 1 from public.survey_capture_files f
               where f.id = capture_id
                 and app_private.can_review_project_area(f.project_id, f.collection_geography_id))
  ));
revoke all on public.survey_capture_quarantine_events from public, anon;
grant select on public.survey_capture_quarantine_events to authenticated;
grant all on public.survey_capture_quarantine_events to service_role;
create function app_private.survey_capture_quarantine_events_append_only()
returns trigger language plpgsql set search_path='' as $$
begin raise exception 'Quarantine events are append-only'; end; $$;
create trigger survey_capture_quarantine_events_append_only
  before update or delete on public.survey_capture_quarantine_events
  for each row execute function app_private.survey_capture_quarantine_events_append_only();
revoke all on function app_private.survey_capture_quarantine_events_append_only() from public, anon, authenticated;

-- Storage read gate (authoritative): quarantined bytes are unreadable
-- even via direct signed-URL creation. Writing branch unchanged.
create or replace function app_private.can_access_capture_file(path text, writing boolean)
returns boolean language sql stable security definer set search_path='' as $$
  select exists (
    select 1 from public.survey_capture_files f
    where f.object_name = path
      and case
        when writing then
          f.collector_id = auth.uid() and app_private.can_collect(f.project_id)
        else
          f.scan_status in ('pass','manual_release','legacy_unscanned')
          and not f.hash_mismatch
          and (
            (f.collector_id = auth.uid() and app_private.can_read_project(f.project_id))
            or app_private.can_review_project_area(f.project_id, f.collection_geography_id)
          )
      end
  );
$$;

-- View authorization: explicit quarantine error for otherwise-authorized
-- readers; unauthorized callers still get the generic refusal.
create or replace function public.authorize_survey_capture_view(p_id uuid) returns text
language plpgsql security definer set search_path='' as $$
declare f public.survey_capture_files;
begin
  select * into f from public.survey_capture_files where id=p_id;
  if not found or not app_private.is_active() or not (
       (f.collector_id=auth.uid() and app_private.can_read_project(f.project_id))
       or app_private.can_review_project_area(f.project_id,f.collection_geography_id))
  then raise exception 'Attachment unavailable'; end if;
  if f.scan_status in ('pending','fail') or f.hash_mismatch then
    raise exception 'Attachment is quarantined pending scan or manual release';
  end if;
  insert into public.audit_events(actor_id,action,detail)
  values(auth.uid(),'survey_attachment_view_authorized',jsonb_build_object('id',p_id,'project',f.project_id,'scan_status',f.scan_status));
  return f.object_name;
end; $$;

-- Reservations: optional hash pin (new client always sends it); every new
-- reservation starts quarantined regardless.
drop function public.reserve_survey_capture_file(uuid,text,text,text,integer,jsonb);
create function public.reserve_survey_capture_file(p_project uuid,p_question text,p_filename text,p_mime text,p_size integer,p_consent jsonb,p_sha256 text default null) returns uuid language plpgsql security definer set search_path='' as $$
declare result uuid:=gen_random_uuid();q jsonb;pr public.survey_projects;
begin
 select * into pr from public.survey_projects where id=p_project for update;
 if not app_private.can_collect(p_project) then raise exception 'Active assignment required';end if;
 if p_consent->'agreed' is distinct from 'true'::jsonb or coalesce(p_consent->>'method','') not in ('verbal','written') or coalesce((p_consent->>'governance_version')::integer,0)<>pr.governance_version then raise exception 'Current consent and policy required before upload';end if;
 if coalesce(p_consent->>'capture_authority','') not in ('adult_subject','representative') or (p_consent->>'capture_authority'='representative' and (length(trim(coalesce(p_consent->>'representative','')))<2 or length(trim(coalesce(p_consent->>'relationship','')))<2)) then raise exception 'Record adult subject or guardian/representative authority before upload';end if;
 if p_size is null or p_size not between 1 and 5242880 or p_filename is null or length(trim(p_filename)) not between 1 and 200 or p_mime is null or p_mime not in ('image/jpeg','image/png','application/pdf') then raise exception 'Invalid file; PDF/JPG/PNG up to 5 MiB';end if;
 if p_sha256 is not null and p_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'Attachment hash must be a sha256 hex digest';end if;
 select x into q from public.survey_templates t cross join lateral jsonb_array_elements(t.questions) x where t.id=pr.template_id and x->>'id'=p_question;
 if q is null or q->>'type' not in ('photo','document') or (q->>'type'='photo' and p_mime='application/pdf') then raise exception 'Invalid attachment question';end if;
 insert into public.survey_capture_files(id,project_id,collector_id,question_id,object_name,filename,mime_type,size_bytes,consent,sha256_hash,scan_status) values(result,p_project,auth.uid(),p_question,result::text,p_filename,p_mime,p_size,jsonb_build_object('capture_authority',p_consent->>'capture_authority','method',p_consent->>'method','representative',left(p_consent->>'representative',200),'relationship',left(p_consent->>'relationship',100),'purpose',pr.purpose,'notice',pr.consent_notice,'consent_version',pr.consent_version,'governance_version',pr.governance_version,'recorded_at',now()),p_sha256,'pending');
 insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,sha256_hash) values(result,p_project,auth.uid(),auth.uid(),'quarantined','pending',p_sha256);
 insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),pr.organization_id,'survey_attachment_reserved',jsonb_build_object('id',result,'project',p_project,'quarantined',true));return result;
end;$$;
revoke all on function public.reserve_survey_capture_file(uuid,text,text,text,integer,jsonb,text) from public,anon;
grant execute on function public.reserve_survey_capture_file(uuid,text,text,text,integer,jsonb,text) to authenticated;

drop function public.reserve_offline_capture_file(uuid,uuid,text,text,text,integer,jsonb);
create function public.reserve_offline_capture_file(p_id uuid,p_project uuid,p_question text,p_filename text,p_mime text,p_size integer,p_consent jsonb,p_sha256 text default null) returns uuid language plpgsql security definer set search_path='' as $$
declare result uuid:=p_id;q jsonb;previous public.survey_capture_files;fingerprint text;legacy_fingerprint text;pr public.survey_projects;
begin
 if p_id is null then raise exception 'Stable attachment ID required';end if;
 if p_sha256 is not null and p_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'Attachment hash must be a sha256 hex digest';end if;
 perform pg_advisory_xact_lock(hashtext('offline-file:'||p_id::text));
 fingerprint:=encode(sha256(convert_to(jsonb_build_array(p_project,p_question,p_filename,p_mime,p_size,p_consent,p_sha256)::text,'UTF8')),'hex');
 legacy_fingerprint:=encode(sha256(convert_to(jsonb_build_array(p_project,p_question,p_filename,p_mime,p_size,p_consent)::text,'UTF8')),'hex');
 select * into previous from public.survey_capture_files where id=p_id;
 if found then
  -- Replay compat: pre-00820 reservations fingerprinted without a hash.
  if previous.collector_id is distinct from auth.uid()
     or (previous.request_fingerprint is distinct from fingerprint
         and not (previous.sha256_hash is null and previous.request_fingerprint is not distinct from legacy_fingerprint))
  then raise exception 'Attachment ID already belongs to different content or consent';end if;
  if not app_private.can_collect(previous.project_id) then raise exception 'Collection unavailable; refresh assignment and project policy';end if;
  if coalesce((p_consent->>'governance_version')::integer,0)<>(select governance_version from public.survey_projects where id=p_project) then raise exception 'Project policy changed; obtain current consent';end if;
  -- A queued pre-00820 reservation replayed by the new client gets its
  -- hash pinned and enters quarantine before bytes upload.
  if previous.sha256_hash is null and p_sha256 is not null then
   update public.survey_capture_files set sha256_hash=p_sha256,scan_status='pending',request_fingerprint=fingerprint where id=p_id;
   insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,sha256_hash) values(p_id,previous.project_id,auth.uid(),auth.uid(),'quarantined','pending',p_sha256);
  end if;
  return p_id;
 end if;
 select * into pr from public.survey_projects where id=p_project for update;
 if not app_private.can_collect(p_project) then raise exception 'Active assignment required';end if;
 if p_consent->'agreed' is distinct from 'true'::jsonb or coalesce(p_consent->>'method','') not in ('verbal','written') or coalesce((p_consent->>'governance_version')::integer,0)<>pr.governance_version then raise exception 'Current consent and policy required before upload';end if;
 if coalesce(p_consent->>'capture_authority','') not in ('adult_subject','representative') or (p_consent->>'capture_authority'='representative' and (length(trim(coalesce(p_consent->>'representative','')))<2 or length(trim(coalesce(p_consent->>'relationship','')))<2)) then raise exception 'Record adult subject or guardian/representative authority before upload';end if;
 if p_size is null or p_size not between 1 and 5242880 or p_filename is null or length(trim(p_filename)) not between 1 and 200 or p_mime is null or p_mime not in ('image/jpeg','image/png','application/pdf') then raise exception 'Invalid file; PDF/JPG/PNG up to 5 MiB';end if;
 select x into q from public.survey_templates t cross join lateral jsonb_array_elements(t.questions) x where t.id=pr.template_id and x->>'id'=p_question;
 if q is null or q->>'type' not in ('photo','document') or (q->>'type'='photo' and p_mime='application/pdf') then raise exception 'Invalid attachment question';end if;
 insert into public.survey_capture_files(id,project_id,collector_id,question_id,object_name,filename,mime_type,size_bytes,consent,request_fingerprint,sha256_hash,scan_status) values(result,p_project,auth.uid(),p_question,result::text,p_filename,p_mime,p_size,jsonb_build_object('capture_authority',p_consent->>'capture_authority','method',p_consent->>'method','representative',left(p_consent->>'representative',200),'relationship',left(p_consent->>'relationship',100),'purpose',pr.purpose,'notice',pr.consent_notice,'consent_version',pr.consent_version,'governance_version',pr.governance_version,'recorded_at',now()),fingerprint,p_sha256,'pending');
 insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,sha256_hash) values(result,p_project,auth.uid(),auth.uid(),'quarantined','pending',p_sha256);
 insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),pr.organization_id,'survey_attachment_reserved',jsonb_build_object('id',result,'project',p_project,'quarantined',true));return result;
end;$$;
revoke all on function public.reserve_offline_capture_file(uuid,uuid,text,text,text,integer,jsonb,text) from public,anon;
grant execute on function public.reserve_offline_capture_file(uuid,uuid,text,text,text,integer,jsonb,text) to authenticated;

-- Manual release: project/area reviewer, never the collector, reason
-- required, hash-mismatch semantics mirror 00780.
create function public.release_survey_capture_from_quarantine(p_id uuid,p_reason text,p_verified_sha256 text default null)
returns jsonb language plpgsql security definer set search_path='' as $$
declare f public.survey_capture_files;org uuid;
begin
 if p_reason is null or length(trim(p_reason)) not between 5 and 1000 then
  raise exception 'A release reason of at least 5 characters is required';end if;
 if p_verified_sha256 is not null and p_verified_sha256 !~ '^[0-9a-f]{64}$' then
  raise exception 'Verified hash must be a sha256 hex digest';end if;
 select * into f from public.survey_capture_files where id=p_id for update;
 if not found or f.scan_status not in ('pending','fail') then
  raise exception 'Quarantined attachment not found';end if;
 if not app_private.is_active() or not app_private.can_review_project_area(f.project_id,f.collection_geography_id) then
  raise exception 'Project/area review permission required';end if;
 if f.collector_id=auth.uid() then
  raise exception 'Cannot release your own attachment from quarantine';end if;
 select organization_id into org from public.survey_projects where id=f.project_id;
 if p_verified_sha256 is not null and f.sha256_hash is not null and p_verified_sha256<>f.sha256_hash then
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
        quarantine_release_reason=trim(p_reason)
  where id=p_id;
 insert into public.survey_capture_quarantine_events(capture_id,project_id,collector_id,actor_id,event_type,scan_status,reason,sha256_hash)
 values(p_id,f.project_id,f.collector_id,auth.uid(),'manual_release','manual_release',trim(p_reason),f.sha256_hash);
 insert into public.audit_events(actor_id,organization_id,action,detail)
 values(auth.uid(),org,'survey_capture_quarantine_manual_release',jsonb_build_object('id',p_id,'project',f.project_id,'reason',trim(p_reason)));
 return jsonb_build_object('released',true,'hash_mismatch',false,'scan_status','manual_release');
end;$$;
revoke all on function public.release_survey_capture_from_quarantine(uuid,text,text) from public,anon;
grant execute on function public.release_survey_capture_from_quarantine(uuid,text,text) to authenticated;

-- Future scanner entry point (service role only), mirror of 00780.
create function public.record_survey_capture_scan_result(p_id uuid,p_result text,p_scanner text,p_sha256 text default null)
returns jsonb language plpgsql security definer set search_path='' as $$
declare f public.survey_capture_files;v_mismatch boolean:=false;org uuid;
begin
 if p_result not in ('pass','fail') then raise exception 'Scan result must be pass or fail';end if;
 if p_scanner is null or length(trim(p_scanner)) not between 1 and 100 then raise exception 'Scanner identifier is required';end if;
 if p_sha256 is not null and p_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'Scanned hash must be a sha256 hex digest';end if;
 select * into f from public.survey_capture_files where id=p_id for update;
 if not found or f.scan_status not in ('pending','fail') then raise exception 'Quarantined attachment not found';end if;
 select organization_id into org from public.survey_projects where id=f.project_id;
 v_mismatch:=p_sha256 is not null and f.sha256_hash is not null and p_sha256<>f.sha256_hash;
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

-- Approval gate: correction/rejection stay available; approval waits
-- until referenced evidence is released/scanned (or legacy-labelled).
create or replace function public.review_survey_response(p_id uuid,p_status text,p_note text,p_version integer)
returns void language plpgsql security definer set search_path='' as $$
declare r public.survey_responses;org uuid;
begin
  select * into r from public.survey_responses where id=p_id for update;
  if not found or not app_private.can_review_project_area(r.project_id,r.collection_geography_id) then raise exception 'Project/area review permission required';end if;
  if r.collector_id=auth.uid() then raise exception 'Cannot review your own survey';end if;
  if r.status<>'submitted' or r.version is distinct from p_version then raise exception 'Only current submitted responses can be reviewed';end if;
  if p_status is null or p_status not in ('approved','correction_required','rejected') or p_note is null or length(trim(p_note)) not between 3 and 2000 then raise exception 'Review decision and note required';end if;
  if p_status='approved' and exists(
    select 1 from jsonb_each_text(r.answers) a
    join public.survey_capture_files f on f.id::text=a.value and f.project_id=r.project_id
    where f.scan_status in ('pending','fail') or f.hash_mismatch)
  then raise exception 'Attachment evidence is quarantined pending scan or manual release';end if;
  update public.survey_responses set status=p_status,review_note=trim(p_note),reviewed_by=auth.uid(),reviewed_at=now(),version=version+1,updated_at=now() where id=p_id;
  select organization_id into org from public.survey_projects where id=r.project_id;
  insert into public.audit_events(actor_id,organization_id,action,detail)
  values(auth.uid(),org,'survey_response_reviewed',jsonb_build_object('id',p_id,'status',p_status,'previous_version',p_version,'collection_geography',r.collection_geography_id));
  insert into public.notifications(user_id,title,body,event_type,category,priority,action_page,action_label,organization_id,project_id,source_kind,source_ref)
  values(r.collector_id,'Survey review','A response was reviewed. Open its survey project for feedback.',
    'survey_response_'||p_status,'survey',case when p_status='correction_required' then 'high' else 'normal' end,'Survey projects','Open response',org,r.project_id,'survey_response',r.id::text);
end;$$;

-- ============ H2: consent ledger wiring ============
-- Tighten direct INSERT: beneficiary history can no longer be forged by
-- any active user; beneficiary rows come only from definer RPCs
-- (save_survey_response grant, withdraw_survey_consent). Account
-- self-service (Privacy & consent panel) and organization-self remain;
-- account-self cannot forge survey/project purposes.
drop policy consent_ledger_insert on public.consent_ledger;
create policy consent_ledger_insert on public.consent_ledger
  for insert to authenticated
  with check (app_private.is_active() and actor_id = auth.uid() and (
    (subject_type = 'account' and subject_id = auth.uid()
      and purpose not in ('survey_participation','project_policy'))
    or (subject_type = 'organization' and subject_id = organization_id
        and organization_id is not null and app_private.ngo_admin(organization_id))
    or app_private.is_admin()
  ));
-- Collector-of-record and project managers can read the beneficiary
-- consent rows linked to their responses (status/withdrawal UI).
drop policy consent_ledger_select on public.consent_ledger;
create policy consent_ledger_select on public.consent_ledger
  for select to authenticated
  using (app_private.is_active() and (
    (subject_type = 'account' and subject_id = auth.uid())
    or app_private.is_admin()
    or (organization_id is not null and app_private.ngo_admin(organization_id))
    or (subject_type = 'beneficiary' and related_record_type = 'survey_response'
        and exists (select 1 from public.survey_responses r
                    where r.id = related_record_id and r.person_id = subject_id
                      and (r.collector_id = auth.uid()
                           or app_private.can_manage_project(r.project_id))))
  ));

-- Withdrawal: append-only. Authorized: project manager / NGO admin /
-- survey manager / platform admin (can_manage_project), or the original
-- collector recording the subject's withdrawal. Existing responses are
-- retained (retention/legal process governs deletion); withdrawal is
-- recorded against the grant's consent version. Idempotent.
create function public.withdraw_survey_consent(p_response uuid,p_reason text default null)
returns jsonb language plpgsql security definer set search_path='' as $$
declare r public.survey_responses;org uuid;latest public.consent_ledger;
begin
 if p_reason is not null and length(trim(p_reason))>1000 then raise exception 'Reason too long';end if;
 select * into r from public.survey_responses where id=p_response;
 if not found then raise exception 'Response unavailable';end if;
 if not app_private.is_active() or not (app_private.can_manage_project(r.project_id) or r.collector_id=auth.uid()) then
  raise exception 'Project management or collector permission required';end if;
 select organization_id into org from public.survey_projects where id=r.project_id;
 select * into latest from public.consent_ledger
  where subject_type='beneficiary' and subject_id=r.person_id and purpose='survey_participation'
  order by id desc limit 1;
 if not found then
  return jsonb_build_object('withdrawn',false,'reason','no_consent_recorded');
 end if;
 if latest.event_type='withdrawn' then
  return jsonb_build_object('withdrawn',true,'already_withdrawn',true,'consent_version',latest.consent_version);
 end if;
 insert into public.consent_ledger(subject_type,subject_id,organization_id,purpose,event_type,consent_version,capture_channel,actor_id,related_record_type,related_record_id,detail)
 values('beneficiary',r.person_id,org,'survey_participation','withdrawn',latest.consent_version,
   case when r.collector_id=auth.uid() and not app_private.can_manage_project(r.project_id) then 'survey_form' else 'admin_recorded' end,
   auth.uid(),'survey_response',r.id,
   jsonb_build_object('project_id',r.project_id,'reason',nullif(trim(coalesce(p_reason,'')),'')));
 insert into public.audit_events(actor_id,organization_id,action,detail)
 values(auth.uid(),org,'survey_consent_withdrawn',jsonb_build_object('id',r.id,'project',r.project_id));
 return jsonb_build_object('withdrawn',true,'already_withdrawn',false,'consent_version',latest.consent_version);
end;$$;
revoke all on function public.withdraw_survey_consent(uuid,text) from public,anon;
grant execute on function public.withdraw_survey_consent(uuid,text) to authenticated;

create or replace function app_private.save_survey_response_v21(p_id uuid,p_project uuid,p_person uuid,p_household uuid,p_name text,p_birth date,p_household_label text,p_answers jsonb,p_consent jsonb,p_submit boolean,p_version integer) returns uuid language plpgsql security definer set search_path='' as $$
 declare proj public.survey_projects;old public.survey_responses;questions jsonb;q jsonb;value jsonb;pid uuid;hid uuid;result uuid;born date;cons jsonb;
 begin
 select * into proj from public.survey_projects where id=p_project for update;
 if not app_private.can_collect(p_project) then raise exception 'Active assignment within project dates required';end if;
 if p_submit is null or p_answers is null or jsonb_typeof(p_answers)<>'object' or octet_length(p_answers::text)>100000 or p_consent is null or jsonb_typeof(p_consent)<>'object' or octet_length(p_consent::text)>5000 then raise exception 'Invalid answers or consent';end if;
 select t.questions into questions from public.survey_templates t where t.id=proj.template_id;
 perform app_private.validate_capture_answers(questions,p_answers,p_submit,p_project);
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
 -- H2: survey consent enters the 2.45 consent ledger (append-only,
 -- version pinned to the project consent version, guardian rule already
 -- enforced above). Suppress duplicate grants on draft edits; a save
 -- after a withdrawal is a re-consent and appends a fresh grant.
 if not exists(select 1 from public.consent_ledger cl where cl.subject_type='beneficiary' and cl.subject_id=pid and cl.purpose='survey_participation' and cl.event_type='granted' and cl.consent_version=proj.consent_version and cl.related_record_id=result
   and not exists(select 1 from public.consent_ledger w where w.subject_type='beneficiary' and w.subject_id=pid and w.purpose='survey_participation' and w.event_type='withdrawn' and w.id>cl.id)) then
  insert into public.consent_ledger(subject_type,subject_id,organization_id,purpose,event_type,consent_version,capture_channel,actor_id,related_record_type,related_record_id,detail)
  values('beneficiary',pid,proj.organization_id,'survey_participation','granted',proj.consent_version,'survey_form',auth.uid(),'survey_response',result,
   jsonb_build_object('project_id',p_project,'template_id',proj.template_id,'method',cons->>'method','guardian_recorded',length(coalesce(cons->>'representative',''))>=2,'governance_version',proj.governance_version,'submitted',p_submit));
 end if;
 insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),proj.organization_id,'survey_response_saved',jsonb_build_object('id',result,'project',p_project,'submitted',p_submit,'previous_version',p_version));return result;
 end;$$;
