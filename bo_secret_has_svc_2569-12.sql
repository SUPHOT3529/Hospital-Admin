-- ═══════════════════════════════════════════════════════════════════════════
-- หลังบ้าน (Hospital-Admin · tpzvdkniinxvqdgjewzi): U4 — คืน has_svc ใน bo_dept_secret_list
-- และกันปุ่ม "ล้าง" (bo_dept_secret_set(p_dept, '')) ไม่ให้ลบ smnc_key ทิ้งไปด้วย
-- ไฟล์: Hospital-Admin/bo_secret_has_svc_2569-12.sql (รอบ .880)
-- คุณสมบัติ: Idempotent (รันซ้ำได้ปลอดภัย) · ห้ามคืนค่าคีย์ใดๆ
-- ═══════════════════════════════════════════════════════════════════════════

drop function if exists public.bo_dept_secret_list();

create or replace function public.bo_dept_secret_list()
returns table(dept_id uuid, set_at timestamp with time zone, kind text, has_svc boolean)
language plpgsql
stable
security definer
set search_path to 'public'
as $function$
begin
  if not public.am_i_owner() then
    raise exception 'forbidden';
  end if;
  return query
    select
      s.dept_id,
      s.set_at,
      case
        when s.svc_key like 'sb_secret_%' then 'secret'
        when s.svc_key ~ '^eyJ' then 'legacy'
        else null
      end as kind,
      (coalesce(s.svc_key, '') ~ '^sb_secret_' or coalesce(s.svc_key, '') ~ '^eyJ') as has_svc
    from public.bo_dept_secret s;
end
$function$;

create or replace function public.bo_dept_secret_set(p_dept uuid, p_key text)
returns jsonb
language plpgsql
security definer
set search_path to 'public'
as $function$
declare
  k text := trim(coalesce(p_key, ''));
begin
  if not public.am_i_owner() then
    raise exception 'forbidden';
  end if;
  if not exists (select 1 from public.departments where id = p_dept) then
    raise exception 'not_found';
  end if;
  if k = '' then
    -- ล้างเฉพาะ svc_key โดยคง smnc_key ไว้ · ลบทั้งแถวเฉพาะเมื่อไม่มี smnc_key เหลืออยู่
    update public.bo_dept_secret
       set svc_key = '',
           set_at = now()
     where dept_id = p_dept
       and nullif(btrim(coalesce(smnc_key, '')), '') is not null;
    if not found then
      delete from public.bo_dept_secret where dept_id = p_dept;
    end if;
    return jsonb_build_object('set', false);
  end if;
  if k ~ '^sb_publishable_' then
    raise exception 'bad_key_publishable';
  end if;
  if not (k ~ '^sb_secret_[A-Za-z0-9_-]{20,}$' or k ~ '^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$')
     or length(k) > 2000 then
    raise exception 'bad_key';
  end if;
  insert into public.bo_dept_secret(dept_id, svc_key, set_at)
  values (p_dept, k, now())
  on conflict (dept_id) do update
    set svc_key = excluded.svc_key,
        set_at  = now();
  insert into public.audit_log (actor, action, target, target_id, detail)
  values (
    auth.uid(),
    'dept_secret_set',
    'departments',
    p_dept,
    jsonb_build_object('kind', case when k like 'sb_secret_%' then 'secret' else 'legacy' end)
  );
  return jsonb_build_object('set', true);
end
$function$;

revoke all on function public.bo_dept_secret_list() from public, anon;
grant execute on function public.bo_dept_secret_list() to authenticated;

revoke all on function public.bo_dept_secret_set(uuid, text) from public, anon;
grant execute on function public.bo_dept_secret_set(uuid, text) to authenticated;

notify pgrst, 'reload schema';
