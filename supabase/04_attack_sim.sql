-- Step 8 helpers. The threat model says the attacker controls Supabase, so for some tests you play
-- a malicious server that ignores the unique constraint.

-- A) Before "Replay (exact copy)" and the "Power loss" test: let duplicate counters in.
alter table readings drop constraint if exists readings_device_id_counter_key;

-- B) Restore the normal constraint afterwards. Fails if duplicate (device_id, counter) rows
--    exist; delete the duplicates first:
--    delete from readings a using readings b
--      where a.device_id = b.device_id and a.counter = b.counter and a.id > b.id;
alter table readings add constraint readings_device_id_counter_key unique (device_id, counter);

-- C) Look at what the attacker sees (Plaintext leak test): only base64 ciphertext.
select id, device_id, counter, key_version, payload, created_at from readings order by id desc limit 20;
