-- Step 2 (dashboard part), as SQL. First create both users in Authentication -> Users
-- (tick "Auto Confirm User"), then replace the two e-mail addresses and run this.

insert into devices (owner_id, device_user_id, device_no, name)
select o.id, d.id, 1, 'Humidity sensor 1'
from auth.users o, auth.users d
where o.email = 'owner@example.com'
  and d.email = 'device@example.com'
returning id as device_id_for_config_h, device_no;
