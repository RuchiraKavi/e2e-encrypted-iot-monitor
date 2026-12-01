-- Step 2: run once in Supabase -> SQL Editor.
-- Core principle: the keys never go in Supabase. Only ciphertext and metadata do.

create table devices (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id),
  device_user_id uuid references auth.users(id),
  device_no int unique not null,
  name text,
  key_version int not null default 1,
  revoked boolean not null default false
);

create table readings (
  id bigint generated always as identity primary key,
  device_id uuid not null references devices(id),
  counter bigint not null,
  key_version int not null,
  payload text not null,
  created_at timestamptz default now(),
  unique (device_id, counter)
);

alter table devices  enable row level security;
alter table readings enable row level security;

create policy "owner reads devices" on devices
  for select using (owner_id = auth.uid());

-- The insert policy below looks up the devices table, so the device account must be able to
-- read its own row.
create policy "device reads itself" on devices
  for select using (device_user_id = auth.uid());

create policy "owner reads readings" on readings
  for select using (exists (
    select 1 from devices d
    where d.id = device_id and d.owner_id = auth.uid()));

create policy "device inserts readings" on readings
  for insert to authenticated
  with check (exists (
    select 1 from devices d
    where d.id = device_id
      and d.device_user_id = auth.uid()
      and not d.revoked));

-- Table privileges for the Data API (RLS above still decides which rows). Newer Supabase
-- projects may not grant these automatically. Nothing is granted to anon.
grant select on devices to authenticated;
grant select, insert on readings to authenticated;

-- The Flutter app subscribes to new rows with Realtime.
alter publication supabase_realtime add table readings;
