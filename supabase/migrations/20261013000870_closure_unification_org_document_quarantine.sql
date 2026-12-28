-- FieldLance — Closure unification + organization document quarantine (00870)
--
-- A. Closure unification (organizations/projects audit HIGH 3): the legacy
--    close_survey_project RPC set survey_projects.status='closed' directly,
--    bypassing the closure state machine (project_closure_state, version,
--    events, locks, audit organization_id). It now delegates to the canonical
--    advance_project_closure(...,'collection_closed',...) transition, so one
--    state machine governs every close path. Collection closure itself has
--    no operational blockers by design (responses remain reviewable);
--    blockers gate the later operational/financial transitions, unchanged.
--    Double-close is idempotent. FL-F02 reopen idempotency is untouched.
--
-- B. Organization document quarantine (audit HIGH 5): partner-NGO application
--    documents and organization compliance documents now follow the same
--    quarantine model as volunteer documents (00780) and survey capture
--    files (00820/00840): SHA-256 pin at reservation, finish lands in
--    state='quarantined'/scan_status='pending', download is blocked at the
--    storage-policy, RPC and UI layers until a reviewer who is not the
--    uploader releases with a reason (or a future scanner records a pass via
--    the service-role-only scan RPCs). Pre-existing ready documents keep the
--    labelled 'legacy_unscanned' status. Residual, stated plainly: SQL
--    cannot read storage bytes, so the hash pin is client-attested and
--    manual reviewer release is the de-facto scanner until a provider is
--    chosen; no provider is invented here.

-- ---------------------------------------------------------------------------
-- A. Closure unification
-- ---------------------------------------------------------------------------
create or replace function public.close_survey_project(p_id uuid)
returns void language plpgsql security definer set search_path='' as $$
declare p public.survey_projects;
begin
  -- Same authority as the canonical collection_closed transition.
  if not app_private.can_manage_project(p_id) then
    raise exception 'Project management permission required';
  end if;
  select * into p from public.survey_projects where id=p_id;
  if not found then raise exception 'Survey project not found'; end if;
  -- Idempotent double-close: already at/past collection closure.
  if p.project_closure_state <> 'open' then return; end if;
  perform public.advance_project_closure(
    p_id, 'collection_closed',
    'Collection closed from the survey project workspace', p.closure_version);
end;
$$;
revoke all on function public.close_survey_project(uuid) from public,anon,authenticated;
grant execute on function public.close_survey_project(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- B1. Quarantine columns on both organization document tables (00780 shape)
-- ---------------------------------------------------------------------------
alter table public.partner_ngo_application_documents
  add column sha256_hash text
    check (sha256_hash is null or sha256_hash ~ '^[0-9a-f]{64}$'),
  add column scan_status text not null default 'legacy_unscanned'
    check (scan_status in ('pending','pass','fail','manual_release','legacy_unscanned')),
  add column scanned_at timestamptz,
  add column scanner text check (scanner is null or length(scanner) between 1 and 100),
  add column hash_mismatch boolean not null default false,
  add column quarantine_released_at timestamptz,
  add column quarantine_released_by uuid references public.accounts(id),
  add column quarantine_release_reason text
    check (quarantine_release_reason is null
           or length(trim(quarantine_release_reason)) between 5 and 1000);
alter table public.organization_compliance_documents
  add column sha256_hash text
    check (sha256_hash is null or sha256_hash ~ '^[0-9a-f]{64}$'),
  add column scan_status text not null default 'legacy_unscanned'
    check (scan_status in ('pending','pass','fail','manual_release','legacy_unscanned')),
  add column scanned_at timestamptz,
  add column scanner text check (scanner is null or length(scanner) between 1 and 100),
  add column hash_mismatch boolean not null default false,
  add column quarantine_released_at timestamptz,
  add column quarantine_released_by uuid references public.accounts(id),
  add column quarantine_release_reason text
    check (quarantine_release_reason is null
           or length(trim(quarantine_release_reason)) between 5 and 1000);

-- In-flight uploads reserved before this migration finish into quarantine.
update public.partner_ngo_application_documents set scan_status='pending' where state='uploading';
update public.organization_compliance_documents set scan_status='pending' where state='uploading';
-- Existing ready/deleting/deleted rows keep the labelled legacy default.

do $$
declare v_name text;
begin
  select conname into v_name from pg_constraint
   where conrelid='public.partner_ngo_application_documents'::regclass and contype='c'
     and pg_get_constraintdef(oid) like '%uploading%ready%deleting%deleted%';
  if v_name is not null then
    execute format('alter table public.partner_ngo_application_documents drop constraint %I',v_name);
  end if;
  select conname into v_name from pg_constraint
   where conrelid='public.organization_compliance_documents'::regclass and contype='c'
     and pg_get_constraintdef(oid) like '%uploading%ready%'
     and pg_get_constraintdef(oid) not like '%quarantined%';
  if v_name is not null then
    execute format('alter table public.organization_compliance_documents drop constraint %I',v_name);
  end if;
end;
$$;
alter table public.partner_ngo_application_documents
  add constraint partner_ngo_application_documents_state_check
    check (state in ('uploading','quarantined','ready','deleting','deleted')),
  add constraint partner_ngo_application_documents_quarantine_coherence check (
    (state='quarantined' and scan_status in ('pending','fail'))
    or (state='uploading' and scan_status='pending')
    or (state='ready' and scan_status in ('pass','manual_release','legacy_unscanned'))
    or state in ('deleting','deleted')),
  add constraint partner_ngo_application_documents_release_pair check (
    (quarantine_released_at is null) = (quarantine_released_by is null));
alter table public.organization_compliance_documents
  add constraint organization_compliance_documents_state_check
    check (state in ('uploading','quarantined','ready','deleting','deleted')),
  add constraint organization_compliance_documents_quarantine_coherence check (
    (state='quarantined' and scan_status in ('pending','fail'))
    or (state='uploading' and scan_status='pending')
    or (state='ready' and scan_status in ('pass','manual_release','legacy_unscanned'))
    or state in ('deleting','deleted')),
  add constraint organization_compliance_documents_release_pair check (
    (quarantine_released_at is null) = (quarantine_released_by is null));
create index partner_ngo_application_documents_quarantine
  on public.partner_ngo_application_documents(state,scan_status,created_at) where state='quarantined';
create index organization_compliance_documents_quarantine
  on public.organization_compliance_documents(state,scan_status,created_at) where state='quarantined';

-- ---------------------------------------------------------------------------
-- B2. Append-only quarantine events (one table, source-discriminated)
-- ---------------------------------------------------------------------------
create table public.organization_document_quarantine_events (
  id bigint generated always as identity primary key,
  source text not null check (source in ('application','compliance')),
  application_document_id uuid references public.partner_ngo_application_documents(id) on delete cascade,
  compliance_document_id uuid references public.organization_compliance_documents(id) on delete cascade,
  event_type text not null check (event_type in ('quarantined','scan_pass','scan_fail','manual_release','hash_mismatch')),
  actor_id uuid references public.accounts(id),
  reason text check (reason is null or length(reason)<=1000),
  detail jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  check ((source='application') = (application_document_id is not null)),
  check ((source='compliance') = (compliance_document_id is not null))
);
create index organization_document_quarantine_events_app
  on public.organization_document_quarantine_events(application_document_id,created_at);
create index organization_document_quarantine_events_compliance
  on public.organization_document_quarantine_events(compliance_document_id,created_at);
alter table public.organization_document_quarantine_events enable row level security;
create policy organization_document_quarantine_events_read
  on public.organization_document_quarantine_events for select to authenticated
  using (app_private.is_active() and (
    (application_document_id is not null and exists(
      select 1 from public.partner_ngo_application_documents d
      where d.id=application_document_id
        and (d.applicant_user_id=auth.uid() or app_private.can_manage_ngos())))
    or (compliance_document_id is not null and exists(
      select 1 from public.organization_compliance_documents d
      where d.id=compliance_document_id
        and app_private.org_settings_access(d.organization_id)))));
revoke all on public.organization_document_quarantine_events from public,anon,authenticated;
grant select on public.organization_document_quarantine_events to authenticated;
grant all on public.organization_document_quarantine_events to service_role;
create function app_private.protect_organization_document_quarantine_events()
returns trigger language plpgsql security definer set search_path='' as $$
begin raise exception 'Organization document quarantine events are append-only'; end;
$$;
revoke all on function app_private.protect_organization_document_quarantine_events() from public,anon,authenticated;
create trigger protect_organization_document_quarantine_events
before update or delete on public.organization_document_quarantine_events
for each row execute function app_private.protect_organization_document_quarantine_events();

-- ---------------------------------------------------------------------------
-- B3. Storage gates: read only when released (ready + pass/manual/legacy,
--     no hash mismatch). Previously application-document reads were not
--     state-gated at all.
-- ---------------------------------------------------------------------------
create or replace function app_private.partner_ngo_document_access(p_path text,p_operation text)
returns boolean language plpgsql stable security definer set search_path='' as $$
declare d public.partner_ngo_application_documents;
begin
 if not app_private.is_active() then return false; end if;
 select * into d from public.partner_ngo_application_documents where object_path=p_path;
 if not found then return false; end if;
 if p_operation='read' then
  return (d.applicant_user_id=auth.uid() or app_private.can_manage_ngos())
    and d.state='ready'
    and d.scan_status in ('pass','manual_release','legacy_unscanned')
    and not d.hash_mismatch;
 end if;
 if d.applicant_user_id<>auth.uid() then return false; end if;
 if p_operation in ('upload','delete') then
  return app_private.partner_ngo_application_editable(d.application_id,auth.uid());
 end if;
 return false;
end;
$$;
create or replace function app_private.org_document_access(p_path text,p_write boolean)
returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.organization_compliance_documents d
   where d.object_path=p_path and app_private.org_settings_access(d.organization_id)
     and (case when p_write
       then (d.state='uploading' and d.uploaded_by=auth.uid())
         or (d.state='deleting' and d.uploaded_by=auth.uid())
       else d.state='ready'
         and d.scan_status in ('pass','manual_release','legacy_unscanned')
         and not d.hash_mismatch end));
$$;
-- Compliance delete policy (quarantined/failed docs must be removable).
drop policy if exists org_compliance_storage_delete on storage.objects;
create policy org_compliance_storage_delete on storage.objects for delete to authenticated
 using(bucket_id='fieldlance-org-compliance' and app_private.org_document_access(name,true));

-- ---------------------------------------------------------------------------
-- B4. Application documents: reserve (hash pin) / finish (quarantine) /
--     download / review / release / scan
-- ---------------------------------------------------------------------------
drop function public.begin_partner_ngo_document_upload(uuid,text,text,bigint,text);
create function public.begin_partner_ngo_document_upload(p_application uuid,p_name text,p_type text,p_bytes bigint,p_kind text,p_sha256 text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare
 a public.partner_ngo_applications;
 d public.partner_ngo_application_documents;
 new_id uuid:=gen_random_uuid();
 suffix text;
begin
 if not app_private.is_active() then raise exception 'Active account required'; end if;
 select * into a from public.partner_ngo_applications where id=p_application and applicant_user_id=auth.uid() for update;
 if not found or a.status not in ('draft','changes_requested') then raise exception 'Editable NGO application required'; end if;
 if p_name is null or length(trim(p_name)) not between 1 and 255 or p_type not in ('application/pdf','image/jpeg','image/png') or p_bytes not between 1 and 5242880
    or p_kind not in ('registration_proof','authorization_letter','tax_document','organization_profile','financial_document','other')
    or p_sha256 is null or lower(trim(p_sha256)) !~ '^[0-9a-f]{64}$'
 then raise exception 'Valid PDF/JPG/PNG application document up to 5 MiB with SHA-256 hash required'; end if;
 if (select count(*) from public.partner_ngo_application_documents where application_id=a.id and state<>'deleted')>=20 then raise exception 'Maximum 20 current application documents'; end if;
 suffix:=case p_type when 'application/pdf' then '.pdf' when 'image/jpeg' then '.jpg' else '.png' end;
 insert into public.partner_ngo_application_documents(id,application_id,applicant_user_id,object_path,file_name,mime_type,byte_size,kind,sha256_hash,scan_status)
 values(new_id,a.id,auth.uid(),auth.uid()::text||'/'||a.id::text||'/'||new_id::text||suffix,trim(p_name),p_type,p_bytes,p_kind,lower(trim(p_sha256)),'pending')
 returning * into d;
 return to_jsonb(d);
end;
$$;

create or replace function public.finish_partner_ngo_document_upload(p_id uuid)
returns void language plpgsql security definer set search_path='' as $$
declare d public.partner_ngo_application_documents;meta jsonb;
begin
 if not app_private.is_active() then raise exception 'Active account required'; end if;
 select * into d from public.partner_ngo_application_documents where id=p_id and applicant_user_id=auth.uid() for update;
 if not found then raise exception 'Pending application document not found'; end if;
 if d.state in ('quarantined','ready') then return; end if; -- idempotent retry
 if d.state<>'uploading' then raise exception 'Pending application document not found'; end if;
 if not app_private.partner_ngo_application_editable(d.application_id,auth.uid()) then raise exception 'Editable NGO application required'; end if;
 select metadata into meta from storage.objects where bucket_id='poem-ngo-applications' and name=d.object_path;
 if meta is null or coalesce((meta->>'size')::bigint,-1)<>d.byte_size or coalesce(meta->>'mimetype','')<>d.mime_type then
  raise exception 'Uploaded document bytes do not match reservation';
 end if;
 update public.partner_ngo_application_documents
   set state='quarantined',scan_status='pending',version=version+1 where id=d.id;
 insert into public.organization_document_quarantine_events(source,application_document_id,event_type,actor_id,detail)
 values('application',d.id,'quarantined',auth.uid(),jsonb_build_object('application',d.application_id,'kind',d.kind));
 insert into public.audit_events(actor_id,subject_id,action,detail)
 values(auth.uid(),auth.uid(),'partner_ngo_document_quarantined',jsonb_build_object('application',d.application_id,'document',d.id,'kind',d.kind));
end;
$$;

create or replace function public.partner_ngo_document_download_path(p_id uuid)
returns text language plpgsql security definer set search_path='' as $$
declare d public.partner_ngo_application_documents;
begin
 if not app_private.is_active() then raise exception 'Active account required'; end if;
 select * into d from public.partner_ngo_application_documents where id=p_id;
 if not found or not (d.applicant_user_id=auth.uid() or app_private.can_manage_ngos()) then
  raise exception 'Application document access denied';
 end if;
 if d.state='quarantined' or d.scan_status in ('pending','fail') or d.hash_mismatch then
  raise exception 'Document is quarantined pending scan or reviewer release and cannot be downloaded';
 end if;
 if d.state<>'ready' then raise exception 'Application document access denied'; end if;
 insert into public.audit_events(actor_id,subject_id,action,detail) values(auth.uid(),d.applicant_user_id,'partner_ngo_document_downloaded',jsonb_build_object('application',d.application_id,'document',d.id));
 return d.object_path;
end;
$$;

create or replace function public.review_partner_ngo_document(p_id uuid,p_status text,p_note text,p_version integer)
returns void language plpgsql security definer set search_path='' as $$
declare d public.partner_ngo_application_documents;
begin
 if not app_private.can_manage_ngos() then raise exception 'FieldLance NGO management permission required'; end if;
 if p_status not in ('accepted','rejected') or p_note is null or length(trim(p_note)) not between 3 and 2000 then raise exception 'Valid document review decision and note required'; end if;
 select * into d from public.partner_ngo_application_documents where id=p_id for update;
 if not found then raise exception 'Ready application document not found'; end if;
 if d.state='quarantined' or d.scan_status in ('pending','fail') or d.hash_mismatch then
  raise exception 'Document is quarantined pending scan or reviewer release and cannot be reviewed';
 end if;
 if d.state<>'ready' then raise exception 'Ready application document not found'; end if;
 if d.applicant_user_id=auth.uid() then raise exception 'You cannot review your own NGO application document'; end if;
 if not exists(select 1 from public.partner_ngo_applications a where a.id=d.application_id and a.status='submitted') then raise exception 'Submitted NGO application required for document review'; end if;
 if d.version is distinct from p_version then raise exception 'Application document changed. Reload before reviewing.'; end if;
 update public.partner_ngo_application_documents set review_status=p_status,review_note=trim(p_note),reviewed_by=auth.uid(),reviewed_at=now(),version=version+1 where id=d.id;
 insert into public.audit_events(actor_id,subject_id,action,detail) values(auth.uid(),d.applicant_user_id,'partner_ngo_document_reviewed',jsonb_build_object('application',d.application_id,'document',d.id,'status',p_status));
end;
$$;

create function public.release_partner_ngo_document_from_quarantine(p_id uuid,p_reason text,p_verified_sha256 text default null)
returns jsonb language plpgsql security definer set search_path='' as $$
declare d public.partner_ngo_application_documents;verified text:=nullif(lower(trim(coalesce(p_verified_sha256,''))),'');
begin
 if not app_private.can_manage_ngos() then raise exception 'FieldLance NGO management permission required'; end if;
 if p_reason is null or length(trim(p_reason)) not between 5 and 1000 then raise exception 'Quarantine release reason (5-1000 characters) required'; end if;
 if verified is not null and verified !~ '^[0-9a-f]{64}$' then raise exception 'Verified SHA-256 must be 64 hex characters'; end if;
 select * into d from public.partner_ngo_application_documents where id=p_id for update;
 if not found or d.state<>'quarantined' then raise exception 'Quarantined application document not found'; end if;
 if d.applicant_user_id=auth.uid() then raise exception 'You cannot release your own NGO application document from quarantine'; end if;
 if not exists(select 1 from storage.objects where bucket_id='poem-ngo-applications' and name=d.object_path) then
  raise exception 'Stored document object is missing; cannot release from quarantine';
 end if;
 if verified is not null and d.sha256_hash is not null and verified<>d.sha256_hash then
  update public.partner_ngo_application_documents
    set scan_status='fail',hash_mismatch=true,scanned_at=now(),version=version+1 where id=d.id;
  insert into public.organization_document_quarantine_events(source,application_document_id,event_type,actor_id,reason)
  values('application',d.id,'hash_mismatch',auth.uid(),trim(p_reason));
  insert into public.audit_events(actor_id,subject_id,action,detail)
  values(auth.uid(),d.applicant_user_id,'partner_ngo_document_hash_mismatch',jsonb_build_object('application',d.application_id,'document',d.id));
  return jsonb_build_object('released',false,'reason','hash_mismatch');
 end if;
 if d.hash_mismatch and (verified is null or d.sha256_hash is null or verified<>d.sha256_hash) then
  raise exception 'Hash mismatch is flagged; release requires a verified SHA-256 matching the pinned hash';
 end if;
 update public.partner_ngo_application_documents
   set state='ready',scan_status='manual_release',hash_mismatch=false,
       quarantine_released_at=now(),quarantine_released_by=auth.uid(),
       quarantine_release_reason=trim(p_reason),version=version+1
 where id=d.id;
 insert into public.organization_document_quarantine_events(source,application_document_id,event_type,actor_id,reason)
 values('application',d.id,'manual_release',auth.uid(),trim(p_reason));
 insert into public.audit_events(actor_id,subject_id,action,detail)
 values(auth.uid(),d.applicant_user_id,'partner_ngo_document_quarantine_released',jsonb_build_object('application',d.application_id,'document',d.id,'reason',trim(p_reason)));
 return jsonb_build_object('released',true);
end;
$$;

create function public.record_partner_ngo_document_scan_result(p_id uuid,p_result text,p_scanner text,p_sha256 text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare d public.partner_ngo_application_documents;digest text:=lower(trim(coalesce(p_sha256,'')));
begin
 if p_result not in ('pass','fail') or p_scanner is null or length(trim(p_scanner)) not between 1 and 100
    or digest !~ '^[0-9a-f]{64}$' then raise exception 'Valid scan result, scanner and SHA-256 required'; end if;
 select * into d from public.partner_ngo_application_documents where id=p_id for update;
 if not found or d.state<>'quarantined' then raise exception 'Quarantined application document not found'; end if;
 if d.sha256_hash is not null and digest<>d.sha256_hash then
  update public.partner_ngo_application_documents
    set scan_status='fail',hash_mismatch=true,scanned_at=now(),scanner=trim(p_scanner),version=version+1 where id=d.id;
  insert into public.organization_document_quarantine_events(source,application_document_id,event_type,actor_id,detail)
  values('application',d.id,'hash_mismatch',auth.uid(),jsonb_build_object('scanner',trim(p_scanner)));
  return jsonb_build_object('released',false,'reason','hash_mismatch');
 end if;
 if p_result='pass' then
  update public.partner_ngo_application_documents
    set state='ready',scan_status='pass',hash_mismatch=false,scanned_at=now(),scanner=trim(p_scanner),version=version+1 where id=d.id;
  insert into public.organization_document_quarantine_events(source,application_document_id,event_type,actor_id,detail)
  values('application',d.id,'scan_pass',auth.uid(),jsonb_build_object('scanner',trim(p_scanner)));
  return jsonb_build_object('released',true);
 end if;
 update public.partner_ngo_application_documents
   set scan_status='fail',scanned_at=now(),scanner=trim(p_scanner),version=version+1 where id=d.id;
 insert into public.organization_document_quarantine_events(source,application_document_id,event_type,actor_id,detail)
 values('application',d.id,'scan_fail',auth.uid(),jsonb_build_object('scanner',trim(p_scanner)));
 return jsonb_build_object('released',false,'reason','scan_fail');
end;
$$;

-- ---------------------------------------------------------------------------
-- B5. Compliance documents: reserve / finish / download / review / release /
--     scan / delete
-- ---------------------------------------------------------------------------
drop function public.reserve_organization_document(uuid,text,text,bigint,date);
create function public.reserve_organization_document(p_org uuid,p_name text,p_type text,p_bytes bigint,p_expires date,p_sha256 text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;new_id uuid:=gen_random_uuid();begin
 perform 1 from public.organizations where id=p_org for update;
 if not app_private.org_settings_access(p_org) then raise exception 'Organization administration required';end if;
 if p_name is null or length(trim(p_name)) not between 1 and 200 or p_type is null or p_type not in ('application/pdf','image/png','image/jpeg') or p_bytes is null or p_bytes not between 1 and 5242880 or (p_expires is not null and not isfinite(p_expires))
    or p_sha256 is null or lower(trim(p_sha256)) !~ '^[0-9a-f]{64}$'
 then raise exception 'PDF, PNG or JPG up to 5 MiB with SHA-256 hash required';end if;
 if (select count(*) from public.organization_compliance_documents where organization_id=p_org and state<>'deleted')>99 then raise exception 'Document limit reached';end if;
 insert into public.organization_compliance_documents(id,organization_id,uploaded_by,file_name,mime_type,byte_size,object_path,expires_on,sha256_hash,scan_status)
 values(new_id,p_org,auth.uid(),trim(p_name),p_type,p_bytes,p_org::text||'/'||new_id::text,p_expires,lower(trim(p_sha256)),'pending') returning * into d;return to_jsonb(d);
end;$$;

create or replace function public.finish_organization_document(p_id uuid)
returns void language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;meta jsonb;begin
 select * into d from public.organization_compliance_documents where id=p_id for update;
 if not found or not app_private.org_settings_access(d.organization_id) or d.uploaded_by<>auth.uid() then raise exception 'Document upload permission required';end if;
 if d.state in ('quarantined','ready') then return;end if;
 if d.state<>'uploading' then raise exception 'Document upload permission required';end if;
 select metadata into meta from storage.objects where bucket_id='fieldlance-org-compliance' and name=d.object_path;
 if meta is null or coalesce((meta->>'size')::bigint,-1)<>d.byte_size or coalesce(meta->>'mimetype','')<>d.mime_type then raise exception 'Uploaded bytes do not match reservation';end if;
 update public.organization_compliance_documents set state='quarantined',scan_status='pending',version=version+1 where id=p_id;
 insert into public.organization_document_quarantine_events(source,compliance_document_id,event_type,actor_id)
 values('compliance',p_id,'quarantined',auth.uid());
 insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),d.organization_id,'organization_document_quarantined',jsonb_build_object('document',p_id));
end;$$;

create function public.organization_document_download_path(p_id uuid)
returns text language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;begin
 select * into d from public.organization_compliance_documents where id=p_id;
 if not found or not app_private.org_settings_access(d.organization_id) then raise exception 'Organization document access denied';end if;
 if d.state='quarantined' or d.scan_status in ('pending','fail') or d.hash_mismatch then
  raise exception 'Document is quarantined pending scan or reviewer release and cannot be downloaded';
 end if;
 if d.state<>'ready' then raise exception 'Organization document access denied';end if;
 insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),d.organization_id,'organization_document_downloaded',jsonb_build_object('document',p_id));
 return d.object_path;
end;$$;

create or replace function public.review_organization_document(p_id uuid,p_status text,p_note text,p_version integer)
returns void language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;begin
 if not app_private.can_manage_ngos() then raise exception 'FieldLance organization review permission required';end if;
 select * into d from public.organization_compliance_documents where id=p_id for update;
 if not found then raise exception 'Document changed; reload';end if;
 if d.state='quarantined' or d.scan_status in ('pending','fail') or d.hash_mismatch then
  raise exception 'Document is quarantined pending scan or reviewer release and cannot be reviewed';
 end if;
 if d.state<>'ready' or d.version is distinct from p_version then raise exception 'Document changed; reload';end if;
 if d.uploaded_by=auth.uid() or exists(select 1 from public.organization_memberships where organization_id=d.organization_id and user_id=auth.uid() and status='active') then raise exception 'Independent reviewer required';end if;
 if p_status is null or p_status not in ('accepted','rejected') or p_note is null or length(trim(p_note)) not between 5 and 1000 then raise exception 'Decision and reason required';end if;
 update public.organization_compliance_documents set review_status=p_status,review_note=trim(p_note),version=version+1 where id=p_id;
 insert into public.audit_events(actor_id,organization_id,action,detail) values(auth.uid(),d.organization_id,'organization_document_reviewed',jsonb_build_object('document',p_id,'decision',p_status,'note',trim(p_note)));
end;$$;

create function public.release_organization_document_from_quarantine(p_id uuid,p_reason text,p_verified_sha256 text default null)
returns jsonb language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;verified text:=nullif(lower(trim(coalesce(p_verified_sha256,''))),'');
begin
 if not app_private.can_manage_ngos() then raise exception 'FieldLance organization review permission required';end if;
 if p_reason is null or length(trim(p_reason)) not between 5 and 1000 then raise exception 'Quarantine release reason (5-1000 characters) required';end if;
 if verified is not null and verified !~ '^[0-9a-f]{64}$' then raise exception 'Verified SHA-256 must be 64 hex characters';end if;
 select * into d from public.organization_compliance_documents where id=p_id for update;
 if not found or d.state<>'quarantined' then raise exception 'Quarantined organization document not found';end if;
 if d.uploaded_by=auth.uid() or exists(select 1 from public.organization_memberships where organization_id=d.organization_id and user_id=auth.uid() and status='active') then raise exception 'Independent reviewer required';end if;
 if not exists(select 1 from storage.objects where bucket_id='fieldlance-org-compliance' and name=d.object_path) then
  raise exception 'Stored document object is missing; cannot release from quarantine';
 end if;
 if verified is not null and d.sha256_hash is not null and verified<>d.sha256_hash then
  update public.organization_compliance_documents
    set scan_status='fail',hash_mismatch=true,scanned_at=now(),version=version+1 where id=d.id;
  insert into public.organization_document_quarantine_events(source,compliance_document_id,event_type,actor_id,reason)
  values('compliance',d.id,'hash_mismatch',auth.uid(),trim(p_reason));
  return jsonb_build_object('released',false,'reason','hash_mismatch');
 end if;
 if d.hash_mismatch and (verified is null or d.sha256_hash is null or verified<>d.sha256_hash) then
  raise exception 'Hash mismatch is flagged; release requires a verified SHA-256 matching the pinned hash';
 end if;
 update public.organization_compliance_documents
   set state='ready',scan_status='manual_release',hash_mismatch=false,
       quarantine_released_at=now(),quarantine_released_by=auth.uid(),
       quarantine_release_reason=trim(p_reason),version=version+1
 where id=d.id;
 insert into public.organization_document_quarantine_events(source,compliance_document_id,event_type,actor_id,reason)
 values('compliance',d.id,'manual_release',auth.uid(),trim(p_reason));
 insert into public.audit_events(actor_id,organization_id,action,detail)
 values(auth.uid(),d.organization_id,'organization_document_quarantine_released',jsonb_build_object('document',d.id,'reason',trim(p_reason)));
 return jsonb_build_object('released',true);
end;$$;

create function public.record_organization_document_scan_result(p_id uuid,p_result text,p_scanner text,p_sha256 text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;digest text:=lower(trim(coalesce(p_sha256,'')));
begin
 if p_result not in ('pass','fail') or p_scanner is null or length(trim(p_scanner)) not between 1 and 100
    or digest !~ '^[0-9a-f]{64}$' then raise exception 'Valid scan result, scanner and SHA-256 required';end if;
 select * into d from public.organization_compliance_documents where id=p_id for update;
 if not found or d.state<>'quarantined' then raise exception 'Quarantined organization document not found';end if;
 if d.sha256_hash is not null and digest<>d.sha256_hash then
  update public.organization_compliance_documents
    set scan_status='fail',hash_mismatch=true,scanned_at=now(),scanner=trim(p_scanner),version=version+1 where id=d.id;
  insert into public.organization_document_quarantine_events(source,compliance_document_id,event_type,actor_id,detail)
  values('compliance',d.id,'hash_mismatch',auth.uid(),jsonb_build_object('scanner',trim(p_scanner)));
  return jsonb_build_object('released',false,'reason','hash_mismatch');
 end if;
 if p_result='pass' then
  update public.organization_compliance_documents
    set state='ready',scan_status='pass',hash_mismatch=false,scanned_at=now(),scanner=trim(p_scanner),version=version+1 where id=d.id;
  insert into public.organization_document_quarantine_events(source,compliance_document_id,event_type,actor_id,detail)
  values('compliance',d.id,'scan_pass',auth.uid(),jsonb_build_object('scanner',trim(p_scanner)));
  return jsonb_build_object('released',true);
 end if;
 update public.organization_compliance_documents
   set scan_status='fail',scanned_at=now(),scanner=trim(p_scanner),version=version+1 where id=d.id;
 insert into public.organization_document_quarantine_events(source,compliance_document_id,event_type,actor_id,detail)
 values('compliance',d.id,'scan_fail',auth.uid(),jsonb_build_object('scanner',trim(p_scanner)));
 return jsonb_build_object('released',false,'reason','scan_fail');
end;$$;

create function public.begin_organization_document_delete(p_id uuid)
returns text language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;begin
 select * into d from public.organization_compliance_documents where id=p_id for update;
 if not found or d.state='deleted' or not app_private.org_settings_access(d.organization_id) then raise exception 'Organization document not found';end if;
 update public.organization_compliance_documents set state='deleting',version=version+1 where id=p_id;
 return d.object_path;
end;$$;
create function public.finish_organization_document_delete(p_id uuid)
returns void language plpgsql security definer set search_path='' as $$
declare d public.organization_compliance_documents;begin
 select * into d from public.organization_compliance_documents where id=p_id for update;
 if not found or d.state<>'deleting' or not app_private.org_settings_access(d.organization_id) then raise exception 'Deleting organization document not found';end if;
 if exists(select 1 from storage.objects where bucket_id='fieldlance-org-compliance' and name=d.object_path) then raise exception 'Remove stored file before completing document removal';end if;
 update public.organization_compliance_documents set state='deleted',version=version+1 where id=p_id;
end;$$;

-- ---------------------------------------------------------------------------
-- B6. Submit accepts quarantined proof (survey precedent: evidence may be
--     submitted quarantined); approval blocks while any document is
--     uploading/quarantined/deleting. Legacy-unscanned accepted documents
--     remain approvable, labelled in the UI. Bodies are 00860's, with only
--     the document gates changed.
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
 if not exists(select 1 from public.partner_ngo_application_documents d where d.application_id=a.id and d.state in ('quarantined','ready') and d.kind='registration_proof') then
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
  if exists(select 1 from public.partner_ngo_application_documents d where d.application_id=a.id and d.state in ('uploading','quarantined','deleting')) then
   raise exception 'Release every quarantined application document (scan or reviewer release) before approving the NGO';
  end if;
  if not exists(select 1 from public.partner_ngo_application_documents d where d.application_id=a.id and d.state='ready' and d.kind='registration_proof' and d.review_status='accepted') then
   raise exception 'Accept registration/legal proof before approving the NGO';
  end if;
  if exists(select 1 from public.partner_ngo_application_documents d where d.application_id=a.id and d.state='ready' and d.review_status<>'accepted') then
   raise exception 'Review every current application document before approving the NGO';
  end if;
  if a.organization_id is not null then raise exception 'Application is already linked to an organization'; end if;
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

-- ---------------------------------------------------------------------------
-- Grants
-- ---------------------------------------------------------------------------
revoke all on function
  public.begin_partner_ngo_document_upload(uuid,text,text,bigint,text,text),
  public.finish_partner_ngo_document_upload(uuid),
  public.partner_ngo_document_download_path(uuid),
  public.review_partner_ngo_document(uuid,text,text,integer),
  public.release_partner_ngo_document_from_quarantine(uuid,text,text),
  public.reserve_organization_document(uuid,text,text,bigint,date,text),
  public.finish_organization_document(uuid),
  public.organization_document_download_path(uuid),
  public.review_organization_document(uuid,text,text,integer),
  public.release_organization_document_from_quarantine(uuid,text,text),
  public.begin_organization_document_delete(uuid),
  public.finish_organization_document_delete(uuid),
  public.submit_partner_ngo_application(uuid,integer),
  public.review_partner_ngo_application(uuid,text,text,integer)
  from public,anon,authenticated;
grant execute on function
  public.begin_partner_ngo_document_upload(uuid,text,text,bigint,text,text),
  public.finish_partner_ngo_document_upload(uuid),
  public.partner_ngo_document_download_path(uuid),
  public.review_partner_ngo_document(uuid,text,text,integer),
  public.release_partner_ngo_document_from_quarantine(uuid,text,text),
  public.reserve_organization_document(uuid,text,text,bigint,date,text),
  public.finish_organization_document(uuid),
  public.organization_document_download_path(uuid),
  public.review_organization_document(uuid,text,text,integer),
  public.release_organization_document_from_quarantine(uuid,text,text),
  public.begin_organization_document_delete(uuid),
  public.finish_organization_document_delete(uuid),
  public.submit_partner_ngo_application(uuid,integer),
  public.review_partner_ngo_application(uuid,text,text,integer)
  to authenticated;
-- Scan results are scanner/service-role only, never a client action.
revoke all on function
  public.record_partner_ngo_document_scan_result(uuid,text,text,text),
  public.record_organization_document_scan_result(uuid,text,text,text)
  from public,anon,authenticated;
grant execute on function
  public.record_partner_ngo_document_scan_result(uuid,text,text,text),
  public.record_organization_document_scan_result(uuid,text,text,text)
  to service_role;
