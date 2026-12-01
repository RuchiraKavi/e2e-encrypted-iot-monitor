# What you need to do, step by step

Everything in the Word guide is implemented. The steps below are the parts only you can do:
accounts, secrets, wiring, flashing, and running the tests on real hardware.

Folder map:

| Folder | What it is |
|---|---|
| `firmware/` | ESP32 PlatformIO project (Steps 3, 5, 7, 9) |
| `core/` | Dart crypto + verification shared by the app and tools (Step 4) |
| `app/` | Flutter app (Steps 6, 7) |
| `supabase/` | SQL to run in Supabase (Steps 2, 7, 8) |
| `tools/` | Attack tests and measurements run on your PC (Steps 8, 9) |

All commands below are typed in PowerShell. `pio` means
`$env:USERPROFILE\.platformio\penv\Scripts\pio.exe` (or just `pio` inside the VS Code PlatformIO
terminal). Make it short with:

```powershell
Set-Alias pio "$env:USERPROFILE\.platformio\penv\Scripts\pio.exe"
```

---

## 1. Wire the sensor (Step 0)

DHT22: VCC -> 3.3V, GND -> GND, DATA -> GPIO 4, plus a 10k resistor from DATA to 3.3V (skip it if
your 3-pin module already has one).

## 2. Supabase (Step 2)

1. Create a free project at https://supabase.com.
2. SQL Editor -> paste all of `supabase/01_schema.sql` -> Run.
3. Authentication -> Users -> Add user, twice, with "Auto Confirm User" ticked:
   - your owner account (e.g. `you@example.com`)
   - the device account (e.g. `device1@example.com`), with a strong password
4. SQL Editor -> open `supabase/02_add_device.sql`, replace the two e-mail addresses with the ones
   from step 3 -> Run. Copy the `device_id_for_config_h` UUID it returns.
5. Project Settings -> API: copy the **Project URL** and the **anon / publishable** key.
   Never copy the `service_role` / secret key into the ESP32 or the app.

## 3. Firmware, Stage A (Steps 3 and 5)

1. Open `firmware/src/config.h` and fill in: `WIFI_SSID`, `WIFI_PASS` (2.4 GHz network),
   `SB_URL`, `SB_ANON`, `DEV_EMAIL`, `DEV_PASS` (device account), `DEVICE_ID` (UUID from 2.4),
   `DEVICE_NO = 1`, and change `SETUP_AP_PASS` (8+ characters). Leave `KEY_STAGE_A 1` for now.
2. Plug in the ESP32 with a data USB cable.
3. Check the crypto on the chip first (the guide says to check the test vector before anything else):
   ```powershell
   cd e:\blockcipher\firmware
   pio run -e selftest -t upload -t monitor
   ```
   You must see `SELFTEST PASSED`. Press Ctrl+C to leave the monitor.
4. Flash the real firmware:
   ```powershell
   pio run -e esp32dev -t upload -t monitor
   ```
   Expected serial output: `BOOT reserved=1-100`, then once a minute
   `PKT ctr=1 ... b64=...` and `POST -> 201 (1 packet)`.
5. Supabase -> Table Editor -> `readings`: rows appear, `payload` is base64 gibberish.

If `POST` shows 401/403: wrong device e-mail/password, wrong `DEVICE_ID`, or the device user is not
set as `device_user_id` on the devices row.

## 4. Flutter app, Stage A (Step 6)

1. Open `app/lib/config.dart`, fill in `supabaseUrl` and `supabaseAnonKey`.
2. Android phone: Settings -> About phone -> tap "Build number" 7 times -> Developer options ->
   enable USB debugging. Connect it by USB.
3. Accept the Android SDK licences once: `flutter doctor --android-licenses` (answer `y`).
4. Run it:
   ```powershell
   cd e:\blockcipher\app
   flutter run
   ```
   (or `flutter build apk --release` and install `build\app\outputs\flutter-apk\app-release.apk`).
   iPhone: needs a Mac with Xcode (`flutter run` there). Web is not supported (the guide says so).
5. Sign in with the **owner** account.
6. Tap the key icon next to your device -> "Stage A: use the hard-coded test key".
7. Tap the device: readings show green "verified" badges and the humidity graph.

## 5. Key lifecycle (Step 7)

### Stage B: random key sent over the device's setup Wi-Fi
1. In `config.h` set `#define KEY_STAGE_A 0`, then `pio run -e esp32dev -t upload -t monitor`.
   The device has no key yet, so it starts in setup mode and prints `SETUP MODE: join Wi-Fi "HumMon-Setup-1"`.
2. App -> key icon -> "Stage B: generate key and send to device" -> enter your Wi-Fi SSID/password.
3. On the phone, join Wi-Fi `HumMon-Setup-1` (password = `SETUP_AP_PASS`). If Android says
   "no internet", choose to stay connected, and turn mobile data off for this minute.
4. Back in the app tap **Send**. Success dialog = the key is stored in the ESP32 NVS. The device
   reboots and starts sending with key_version 2.
5. Reconnect the phone to normal internet. In Supabase run the first line of
   `supabase/03_key_lifecycle.sql` (`key_version = 2`).

### Stage C: QR code
1. Put the device in setup mode: press EN/RST, then within 3 seconds hold BOOT for 1 second
   (or type `setup` + Enter in the serial monitor within 3 seconds).
2. App -> key icon -> "Stage C: show provisioning QR". The QR holds device_no + key + Wi-Fi.
3. A plain ESP32 has no camera, so its setup mode reads the same text over serial: scan the QR
   with your PC (or press "Copy text" and move it over), paste it into the serial monitor
   (`pio device monitor`) and press Enter. The device answers `{"ok":true,...}` and reboots.
   (A camera board, such as an ESP32-CAM, could read the QR directly. The payload format is the same.)

### Stage D: rotation
Setup mode as in Stage C step 1, then the app's "Stage D: rotate key". The app keeps every old
key, so old rows still verify. Packets still using an old key after the rotation are rejected as
"stale key". Then set the new `key_version` in Supabase (03 file).

### Stage E: revocation
Run the `revoked = true` line of `03_key_lifecycle.sql`. The device log now shows `POST -> 403`.
Then rotate the key (Stage D), then run `revoked = false`.

### Stage F: flash + NVS encryption (do this last, on a spare board if you can)
`pio run -e esp32dev_secure -t upload -t monitor`.
This build compiles ESP-IDF from source, so the first run takes about 7 minutes. It uses the same
`config.h`, but always with `KEY_STAGE_A 0` (no hard-coded key in an encrypted build).
The first boot **permanently burns eFuses**: the flash gets encrypted and NVS (key, counter,
Wi-Fi password) is encrypted with keys in the `nvs_keys` partition. The file `sdkconfig.defaults`
uses *development* mode, so you can still re-flash over USB. Release mode cannot be undone; only use
it on a finished device. After the first encrypted boot, provision the key again (Stage B).

## 6. Pin the TLS certificate (build order step 4)

```powershell
node e:\blockcipher\tools\get_root_ca.js https://YOURPROJECT.supabase.co --bundle
```
Paste the printed `const char* const SB_ROOT_CA = ...;` over the `SB_ROOT_CA = nullptr` line in
`config.h` and upload again. The warning `TLS certificate not verified` disappears.

## 7. Deep sleep and batching (build order step 5, last)

In `config.h`: `#define USE_DEEP_SLEEP 1` and for example `#define BATCH_SIZE 5`. The counter and
queued packets survive deep sleep in RTC memory, and the NVS block reservation still protects against
power loss.

## 8. Attack tests (Step 8)

1. Fill in `tools/config.json`: URL, anon key, owner + device e-mail/password, `device_id`,
   `device_no`. For the tests that edit the database as the attacker, also put the
   `service_role_key` there. It stays on your PC only. If you leave it empty, make those edits by
   hand in the Table Editor and then run `verify`.
2. After a key rotation, paste the app's Keys -> "Export keys" -> "Copy backup text" into
   `key_backup`.
3. Run from `e:\blockcipher\tools` (`dart pub get` once first):

| Guide test | Command | Expected |
|---|---|---|
| Plaintext leak | `dart run bin/hummon.dart leak` | PASS: only base64 ciphertext |
| Tampering | `dart run bin/hummon.dart tamper --keep` then look in the app | row marked tampered |
| Replay (exact copy) | run block A of `supabase/04_attack_sim.sql`, then `dart run bin/hummon.dart replay-exact` | replayed |
| Replay (counter edited) | `dart run bin/hummon.dart replay-counter` | replayed + tampered |
| Deletion / reorder | `dart run bin/hummon.dart delete` and `dart run bin/hummon.dart reorder` | gap / backwards counter |
| Nonce reuse (control) | see below | XOR leak shown, then 0 with the fix |
| Power loss | see below | zero repeated counters |
| Revoked device | `dart run bin/hummon.dart revoked` | RLS rejects the insert |
| Stale key | after a rotation: `dart run bin/hummon.dart stale-key` | stale key, rejected |
| Any time | `dart run bin/hummon.dart verify` | status of every row |

**Nonce reuse (control):**
```powershell
cd e:\blockcipher\firmware
pio run -e nonce_reuse_test -t upload -t monitor     # wait for 2 PKT lines, press EN/RST, wait for 2 more, Ctrl+C
cd ..\tools
dart run bin/hummon.dart nonce-reuse ..\firmware\logs\device-monitor-*.log
```
It prints C1 xor C2 = P1 xor P2 and recovers the second reading. Then delete `firmware\logs`,
flash `esp32dev` again with `pio run -e esp32dev -t upload; pio device monitor -f time -f log2file`,
repeat the resets, and run the same command on the new log: "Counters used more than once: 0".
(`dart run bin/hummon.dart nonce-reuse --demo` shows the same thing offline.)

**Power loss:** run block A of `04_attack_sim.sql`, then
`pio run -e power_test -t upload -t monitor` (one reading every 5 s). Pull the USB/power cable 50+
times. Each time plug it back in and restart the monitor with `pio device monitor -e power_test`
(each run writes a new log file to `firmware\logs\`). Then:
```powershell
dart run bin/hummon.dart power-loss ..\firmware\logs\device-monitor-*.log --db
```
Finally run block B of `04_attack_sim.sql` to restore the unique constraint.

## 9. Measurements (Step 9)

- Encrypt+MAC time vs AES: `pio run -e bench -t upload -t monitor`.
- Flash/RAM footprint: printed after every `pio run` (main firmware: about 39% flash, 15% RAM).
- Packet size, Dart verify time, ESP32 crypto time from logs, sensor-to-database latency:
  `dart run bin/hummon.dart metrics ..\firmware\logs\device-monitor-*.log`
- End-to-end latency to the app: shown on the device screen for readings that arrive live.
- Energy: needs an INA219 (or similar) in series with the supply. Measure with `USE_DEEP_SLEEP` 0
  vs 1 and `BATCH_SIZE` 1 vs 5 for the battery-life and alert-delay comparison.

## Already done for you

- Python 3.12 and PlatformIO Core were installed on this PC, plus the ESP32 platform.
- The guide's test vector passes in C++ and Dart. C++ and Dart produce identical CMAC tags
  (including the empty message), derived keys and packets, and an independent third
  implementation agrees with both.
- All firmware environments compile, the Dart tests pass (29), and a debug Android APK builds.
