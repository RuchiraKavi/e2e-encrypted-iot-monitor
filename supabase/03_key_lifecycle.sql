-- Step 7, server side. Run the matching block in the SQL Editor (or edit the row in Table Editor).

-- Stage D (rotation): after the app has delivered key_version N to the device, record it.
update devices set key_version = 2 where device_no = 1;

-- Stage E (revocation): RLS then rejects every insert from this device account.
-- Afterwards rotate the key (Stage D) before un-revoking the device.
update devices set revoked = true where device_no = 1;

-- Undo revocation after the key has been rotated.
update devices set revoked = false where device_no = 1;
