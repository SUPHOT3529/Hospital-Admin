-- ════════════════════════════════════════════════════════════════════
-- หลังบ้าน (Hospital-Admin · tpzvdkniinxvqdgjewzi): กุญแจอัปเดต HMAC (smnc_key) + ล็อกแผนก protected
-- รันซ้ำได้ (idempotent) · ไม่กระทบข้อมูลเดิม
-- ════════════════════════════════════════════════════════════════════

alter table public.bo_dept_secret add column if not exists smnc_key text;
alter table public.departments add column if not exists protected boolean not null default false;

update public.departments
set protected = true
where repo_name = 'Hospital';

-- RPC บันทึกกุญแจอัปเดต HMAC ของแผนก (เฉพาะเจ้าของระบบ · อ่านกลับจากฝั่งเว็บไม่ได้)
create or replace function public.bo_dept_smnc_set(p_dept uuid, p_key text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $bo$
declare
  v_key text := btrim(coalesce(p_key, ''));
begin
  if not public.is_owner() then
    raise exception 'forbidden';
  end if;
  if p_dept is null then
    raise exception 'bad_dept';
  end if;
  if length(v_key) < 48 then
    raise exception 'bad_smnc_key';
  end if;

  update public.bo_dept_secret
  set smnc_key = v_key
  where dept_id = p_dept;

  if not found then
    insert into public.bo_dept_secret (dept_id, svc_key, smnc_key)
    values (p_dept, '', v_key);
  end if;
end;
$bo$;

revoke all on function public.bo_dept_smnc_set(uuid, text) from public, anon;
grant execute on function public.bo_dept_smnc_set(uuid, text) to authenticated;

-- 3.1-A: ล็อกคอลัมน์ departments.protected ห้ามเปลี่ยนจาก true -> false และห้ามลบแถวที่ protected = true ยกเว้น postgres (SQL Editor)
create or replace function public.bo_departments_lock_protected()
returns trigger
language plpgsql
set search_path = public
as $bo$
begin
  if tg_op = 'DELETE' then
    if old.protected is true and current_user <> 'postgres' then
      raise exception 'protected_department_locked';
    end if;
    return old;
  end if;
  if old.protected is true
     and new.protected is distinct from true
     and current_user <> 'postgres' then
    raise exception 'protected_department_locked';
  end if;
  return new;
end;
$bo$;

drop trigger if exists departments_lock_protected on public.departments;
create trigger departments_lock_protected
  before update or delete on public.departments
  for each row execute function public.bo_departments_lock_protected();

-- 3.1-C helper: ตรวจว่าแผนกมี smnc_key อยู่แล้วหรือไม่ (คืนเฉพาะ boolean ไม่คืนค่ากุญแจ)
create or replace function public.bo_dept_smnc_has(p_dept uuid)
returns boolean
language plpgsql
stable
security definer
set search_path = public
as $bo$
begin
  if not public.is_owner() then
    raise exception 'forbidden';
  end if;
  if p_dept is null then
    return false;
  end if;
  return exists (
    select 1 from public.bo_dept_secret
     where dept_id = p_dept
       and nullif(btrim(smnc_key), '') is not null
  );
end;
$bo$;

revoke all on function public.bo_dept_smnc_has(uuid) from public, anon;
grant execute on function public.bo_dept_smnc_has(uuid) to authenticated;

notify pgrst, 'reload schema';
