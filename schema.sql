-- ============================================================
-- مُتَرَبِّي (Mutarabbi) — Supabase schema + RLS
-- Ready to run when the cloud backend is approved. Not active yet.
-- Run in Supabase SQL editor on a fresh project.
-- ============================================================

create extension if not exists "pgcrypto";

-- ---------- enums ----------
do $$ begin
  create type app_role as enum ('admin','sheikh','member');
exception when duplicate_object then null; end $$;

do $$ begin
  create type task_type as enum ('check','number','duration');
exception when duplicate_object then null; end $$;

do $$ begin
  create type compare_rule as enum ('gte','lte');
exception when duplicate_object then null; end $$;

-- ---------- profiles (mirrors auth.users) ----------
create table if not exists profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  name_ar text not null,
  name_en text,
  email text,
  role app_role not null default 'member',
  level_id uuid,
  group_id uuid,
  join_date date not null default current_date,
  active boolean not null default true,
  must_change_password boolean not null default true,
  lang text not null default 'ar' check (lang in ('ar','en')),
  theme text not null default 'green',
  created_at timestamptz not null default now()
);

-- ---------- levels ----------
create table if not exists levels (
  id uuid primary key default gen_random_uuid(),
  name_ar text not null,
  name_en text,
  sort_order int not null default 0
);

-- ---------- groups ----------
create table if not exists groups (
  id uuid primary key default gen_random_uuid(),
  name_ar text not null,
  name_en text,
  leader_id uuid references profiles(id) on delete set null,
  sort_order int not null default 0
);

alter table profiles
  add constraint profiles_level_fk foreign key (level_id) references levels(id) on delete set null,
  add constraint profiles_group_fk foreign key (group_id) references groups(id) on delete set null;

-- ---------- tasks catalog ----------
create table if not exists tasks (
  id uuid primary key default gen_random_uuid(),
  key text unique not null,
  name_ar text not null,
  name_en text,
  category text not null default 'other',
  type task_type not null default 'check',
  cmp compare_rule not null default 'gte',
  active boolean not null default true,
  sort_order int not null default 0,
  unit_ar text,
  unit_en text
);

create table if not exists level_task_targets (
  task_id uuid references tasks(id) on delete cascade,
  level_id uuid references levels(id) on delete cascade,
  target numeric not null default 1,
  primary key (task_id, level_id)
);

-- ---------- daily logs ----------
create table if not exists daily_logs (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references profiles(id) on delete cascade,
  log_date date not null,
  task_id uuid not null references tasks(id) on delete cascade,
  value_bool boolean,
  value_num numeric,
  updated_by uuid references profiles(id),
  updated_at timestamptz not null default now(),
  unique (member_id, log_date, task_id)
);
create index if not exists daily_logs_member_date on daily_logs(member_id, log_date desc);

-- ---------- notifications ----------
create table if not exists notifications (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid references profiles(id) on delete set null,
  target_id uuid references profiles(id) on delete cascade, -- null = everyone
  text_ar text not null,
  text_en text,
  kind text default 'log',
  created_at timestamptz not null default now()
);
create table if not exists notification_reads (
  notification_id uuid references notifications(id) on delete cascade,
  profile_id uuid references profiles(id) on delete cascade,
  read_at timestamptz not null default now(),
  primary key (notification_id, profile_id)
);

-- ---------- chat ----------
create table if not exists messages (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references profiles(id) on delete cascade,
  body text not null default '',
  image_url text,
  reply_to uuid references messages(id) on delete set null,
  deleted boolean not null default false,
  created_at timestamptz not null default now()
);
create table if not exists reactions (
  message_id uuid references messages(id) on delete cascade,
  profile_id uuid references profiles(id) on delete cascade,
  emoji text not null,
  primary key (message_id, profile_id, emoji)
);
create table if not exists message_reads (
  message_id uuid references messages(id) on delete cascade,
  profile_id uuid references profiles(id) on delete cascade,
  read_at timestamptz not null default now(),
  primary key (message_id, profile_id)
);

-- ---------- points / audit ----------
create table if not exists points (
  member_id uuid references profiles(id) on delete cascade,
  period_key text not null, -- e.g. '2026-12' hijri month or '2026-W51'
  points int not null default 0,
  streak int not null default 0,
  updated_at timestamptz not null default now(),
  primary key (member_id, period_key)
);

create table if not exists audit_log (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid references profiles(id) on delete set null,
  action text not null,
  detail text,
  created_at timestamptz not null default now()
);

create table if not exists app_settings (
  key text primary key,
  value jsonb not null
);

-- ============================================================
-- helper functions
-- ============================================================
create or replace function current_role_of() returns app_role
language sql stable security definer set search_path = public as $$
  select role from profiles where id = auth.uid();
$$;

create or replace function is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select role = 'admin' from profiles where id = auth.uid()), false);
$$;

create or replace function is_sheikh() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select role = 'sheikh' from profiles where id = auth.uid()), false);
$$;

create or replace function my_group() returns uuid
language sql stable security definer set search_path = public as $$
  select group_id from profiles where id = auth.uid();
$$;

create or replace function leads_group(g uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists(select 1 from groups where id = g and leader_id = auth.uid());
$$;

-- block removing the last admin
create or replace function protect_last_admin() returns trigger
language plpgsql as $$
begin
  if old.role = 'admin' and (new.role <> 'admin' or new.active = false) then
    if (select count(*) from profiles where role = 'admin' and active) <= 1 then
      raise exception 'cannot remove the last admin';
    end if;
  end if;
  return new;
end $$;
drop trigger if exists trg_protect_last_admin on profiles;
create trigger trg_protect_last_admin before update on profiles
for each row execute function protect_last_admin();

-- audit every role change
create or replace function log_role_change() returns trigger
language plpgsql security definer as $$
begin
  if new.role <> old.role then
    insert into audit_log(actor_id, action, detail)
    values (auth.uid(), 'role_changed', old.name_ar || ': ' || old.role || ' -> ' || new.role);
  end if;
  return new;
end $$;
drop trigger if exists trg_log_role_change on profiles;
create trigger trg_log_role_change after update on profiles
for each row execute function log_role_change();

-- ============================================================
-- RLS
-- ============================================================
alter table profiles enable row level security;
alter table levels enable row level security;
alter table groups enable row level security;
alter table tasks enable row level security;
alter table level_task_targets enable row level security;
alter table daily_logs enable row level security;
alter table notifications enable row level security;
alter table notification_reads enable row level security;
alter table messages enable row level security;
alter table reactions enable row level security;
alter table message_reads enable row level security;
alter table points enable row level security;
alter table audit_log enable row level security;
alter table app_settings enable row level security;

-- profiles: everyone signed-in can read the community roster; only admins write
drop policy if exists profiles_read on profiles;
create policy profiles_read on profiles for select to authenticated using (true);
drop policy if exists profiles_self_update on profiles;
create policy profiles_self_update on profiles for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid() and role = (select role from profiles p2 where p2.id = auth.uid()));
drop policy if exists profiles_admin_all on profiles;
create policy profiles_admin_all on profiles for all to authenticated using (is_admin()) with check (is_admin());

-- reference tables: read for all, write for admin
drop policy if exists levels_read on levels;   create policy levels_read on levels for select to authenticated using (true);
drop policy if exists levels_admin on levels;  create policy levels_admin on levels for all to authenticated using (is_admin()) with check (is_admin());
drop policy if exists groups_read on groups;   create policy groups_read on groups for select to authenticated using (true);
drop policy if exists groups_admin on groups;  create policy groups_admin on groups for all to authenticated using (is_admin()) with check (is_admin());
drop policy if exists tasks_read on tasks;     create policy tasks_read on tasks for select to authenticated using (true);
drop policy if exists tasks_admin on tasks;    create policy tasks_admin on tasks for all to authenticated using (is_admin()) with check (is_admin());
drop policy if exists ltt_read on level_task_targets;  create policy ltt_read on level_task_targets for select to authenticated using (true);
drop policy if exists ltt_admin on level_task_targets; create policy ltt_admin on level_task_targets for all to authenticated using (is_admin()) with check (is_admin());
drop policy if exists settings_read on app_settings;   create policy settings_read on app_settings for select to authenticated using (true);
drop policy if exists settings_admin on app_settings;  create policy settings_admin on app_settings for all to authenticated using (is_admin()) with check (is_admin());

-- daily logs: own rows; admins all; sheikh read-only; group leaders read their group
drop policy if exists logs_read on daily_logs;
create policy logs_read on daily_logs for select to authenticated using (
  member_id = auth.uid() or is_admin() or is_sheikh()
  or exists (select 1 from profiles p where p.id = daily_logs.member_id and leads_group(p.group_id))
);
drop policy if exists logs_write_self on daily_logs;
create policy logs_write_self on daily_logs for insert to authenticated with check (
  (member_id = auth.uid() and not is_sheikh()) or is_admin()
);
drop policy if exists logs_update_self on daily_logs;
create policy logs_update_self on daily_logs for update to authenticated using (
  (member_id = auth.uid() and not is_sheikh()) or is_admin()
) with check (
  (member_id = auth.uid() and not is_sheikh()) or is_admin()
);
drop policy if exists logs_delete_self on daily_logs;
create policy logs_delete_self on daily_logs for delete to authenticated using (
  (member_id = auth.uid() and not is_sheikh()) or is_admin()
);

-- notifications
drop policy if exists notif_read on notifications;
create policy notif_read on notifications for select to authenticated using (target_id is null or target_id = auth.uid() or is_admin());
drop policy if exists notif_insert on notifications;
create policy notif_insert on notifications for insert to authenticated with check (actor_id = auth.uid());
drop policy if exists notif_admin on notifications;
create policy notif_admin on notifications for delete to authenticated using (is_admin());
drop policy if exists nreads_own on notification_reads;
create policy nreads_own on notification_reads for all to authenticated using (profile_id = auth.uid()) with check (profile_id = auth.uid());

-- chat: all signed-in read; own write; admin moderate
drop policy if exists msg_read on messages;   create policy msg_read on messages for select to authenticated using (true);
drop policy if exists msg_insert on messages; create policy msg_insert on messages for insert to authenticated with check (member_id = auth.uid() and not is_sheikh());
drop policy if exists msg_update on messages; create policy msg_update on messages for update to authenticated using (member_id = auth.uid() or is_admin()) with check (member_id = auth.uid() or is_admin());
drop policy if exists msg_delete on messages; create policy msg_delete on messages for delete to authenticated using (member_id = auth.uid() or is_admin());
drop policy if exists react_read on reactions; create policy react_read on reactions for select to authenticated using (true);
drop policy if exists react_own on reactions;  create policy react_own on reactions for all to authenticated using (profile_id = auth.uid()) with check (profile_id = auth.uid());
drop policy if exists mreads_own on message_reads; create policy mreads_own on message_reads for all to authenticated using (profile_id = auth.uid()) with check (profile_id = auth.uid());

-- points / audit
drop policy if exists points_read on points; create policy points_read on points for select to authenticated using (true);
drop policy if exists points_admin on points; create policy points_admin on points for all to authenticated using (is_admin()) with check (is_admin());
drop policy if exists audit_read on audit_log; create policy audit_read on audit_log for select to authenticated using (is_admin());
drop policy if exists audit_insert on audit_log; create policy audit_insert on audit_log for insert to authenticated with check (actor_id = auth.uid());

-- ============================================================
-- seed (same data as the local build)
-- ============================================================
insert into levels (name_ar, name_en, sort_order) values
  ('التمهيدية','Preparatory',0), ('الأولى','Level 1',1), ('الثانية','Level 2',2), ('الثالثة','Level 3',3)
on conflict do nothing;

insert into tasks (key, name_ar, name_en, category, type, cmp, sort_order, unit_ar, unit_en) values
  ('fajr','الفجر في المسجد','Fajr in congregation','prayers','check','gte',1,null,null),
  ('dhuhr','الظهر في المسجد','Dhuhr in congregation','prayers','check','gte',2,null,null),
  ('asr','العصر في المسجد','Asr in congregation','prayers','check','gte',3,null,null),
  ('maghrib','المغرب في المسجد','Maghrib in congregation','prayers','check','gte',4,null,null),
  ('isha','العشاء في المسجد','Isha in congregation','prayers','check','gte',5,null,null),
  ('rawatib','السنن الرواتب (12 ركعة)','Sunnah Rawatib (12 rak''ahs)','nawafil','number','gte',6,'ركعة','rak'),
  ('duha','صلاة الضحى','Duha prayer','nawafil','check','gte',7,null,null),
  ('qiyam','قيام الليل','Night prayer (Qiyam)','nawafil','number','gte',8,'ركعة','rak'),
  ('bayn','بين العشائين','Between the two prayers','other','check','gte',9,null,null),
  ('quran','الورد القرآني','Qur''an reading','other','number','gte',10,'جزء','juz'),
  ('tilawa','تلاوة تعبدًا','Recitation with devotion','other','check','gte',11,null,null),
  ('fasting','الصيام','Fasting','other','check','gte',12,null,null),
  ('sadaqa','الصدقة','Charity','other','check','gte',13,null,null),
  ('adhkar_am','أذكار الصباح','Morning adhkar','adhkar','check','gte',14,null,null),
  ('adhkar_pm','أذكار المساء','Evening adhkar','adhkar','check','gte',15,null,null),
  ('adhkar_count','عدد الأذكار','Adhkar count','adhkar','number','gte',16,'ذكر','dhikr'),
  ('birr','بر الوالدين','Kindness to parents','family','check','gte',17,null,null),
  ('sleep','ساعات النوم','Sleep hours','sleep','number','lte',18,'ساعة','h'),
  ('sila','صلة الرحم','Family ties','family','check','gte',19,null,null)
on conflict (key) do nothing;

-- targets: per level (level ids resolved by name)
insert into level_task_targets (task_id, level_id, target)
select t.id, l.id, v.target
from (values
  ('rawatib',0,12),('rawatib',1,12),('rawatib',2,12),('rawatib',3,12),
  ('qiyam',0,3),('qiyam',1,5),('qiyam',2,7),('qiyam',3,11),
  ('quran',0,0.5),('quran',1,0.5),('quran',2,2),('quran',3,3),
  ('adhkar_count',0,100),('adhkar_count',1,500),('adhkar_count',2,1000),('adhkar_count',3,2000),
  ('sleep',0,5),('sleep',1,5),('sleep',2,5),('sleep',3,5)
) as v(key, lvl_order, target)
join tasks t on t.key = v.key
join levels l on l.sort_order = v.lvl_order
on conflict do nothing;

insert into app_settings(key, value) values
  ('tracked_task', '"fajr"'::jsonb),
  ('monthly_goal', '30'::jsonb),
  ('missed_threshold', '3'::jsonb),
  ('sleep_target', '5'::jsonb)
on conflict (key) do nothing;

-- NOTE: create the auth users first (Supabase dashboard or admin API), then insert
-- matching profiles rows with role/level_id/group_id. The 18 members + sheikh from
-- section 14 of the spec are created by the app's Members screen once auth is wired.
