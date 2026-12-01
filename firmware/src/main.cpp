#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <WebServer.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <DHT.h>
#include <time.h>
#include <math.h>
#include <esp_sleep.h>
#include "mbedtls/base64.h"
#include "config.h"
#include "speck.h"
#include "packet.h"

const uint64_t COUNTER_BLOCK = 100;      // counter values reserved in NVS per boot
const uint8_t  QUEUE_CAP = 32;
static_assert(BATCH_SIZE >= 1 && BATCH_SIZE <= QUEUE_CAP, "BATCH_SIZE must be 1..32");
const uint32_t RTC_MAGIC = 0x484D4F4E;   // "HMON"
const time_t   MIN_VALID_TIME = 1700000000;

struct QueuedPacket { uint64_t ctr; uint8_t kv; uint8_t pkt[PACKET_LEN]; };

// RTC slow memory survives deep sleep but not a power cut. Values here are only trusted after a
// timer wake-up; the counter in RTC is always below the limit already persisted in NVS.
RTC_DATA_ATTR uint32_t rtcMagic;
RTC_DATA_ATTR uint64_t rtcNextCtr, rtcLimitCtr;
RTC_DATA_ATTR uint8_t  rtcQueueLen;
RTC_DATA_ATTR QueuedPacket rtcQueue[QUEUE_CAP];
RTC_DATA_ATTR char     rtcToken[1400];
RTC_DATA_ATTR uint32_t rtcTokenExp;

// Created in setup() after the type is chosen (DHT22, DHT11, or auto).
DHT* dht = nullptr;
uint8_t dhtTypeUsed = 0;
Preferences prefs;
Speck encC, macC;
uint8_t keyVer;
uint64_t nextCtr, limitCtr;
String wifiSsid, wifiPass;
bool wifiStarted = false;
String accessToken;
uint32_t tokenExp;

// ---------------------------------------------------------------- helpers

static String u64str(uint64_t v) {
  char buf[21]; int i = 20; buf[i] = 0;
  do { buf[--i] = '0' + (v % 10); v /= 10; } while (v);
  return String(buf + i);
}

[[noreturn]] static void fatal(const char* msg) {
  Serial.printf("FATAL: %s. Halted, no packets will be sent.\n", msg);
  while (true) delay(1000);
}

static int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool parseHexKey(const char* s, uint8_t out[16]) {
  if (!s || strlen(s) != 32) return false;
  for (int i = 0; i < 16; i++) {
    int h = hexNibble(s[2 * i]), l = hexNibble(s[2 * i + 1]);
    if (h < 0 || l < 0) return false;
    out[i] = (uint8_t)((h << 4) | l);
  }
  return true;
}

static String base64(const uint8_t* data, size_t len) {
  unsigned char b64[64]; size_t olen = 0;
  mbedtls_base64_encode(b64, sizeof(b64), &olen, data, len);
  b64[olen] = 0;
  return String((char*)b64);
}

static bool timeValid() { return time(nullptr) >= MIN_VALID_TIME; }

// ---------------------------------------------------------------- keys

// NVS key "key" = key_ver(1) | master(16), written as one blob so a power cut cannot pair a
// new key with an old key_ver.
static uint8_t storedKeyVersion() {
  uint8_t blob[17];
  if (!prefs.isKey("key") || prefs.getBytes("key", blob, 17) != 17) return 0;
  return blob[0];
}

static bool loadKeys() {
  uint8_t master[16];
#if KEY_STAGE_A
  memcpy(master, MASTER, 16);
  keyVer = KEY_VER_STAGE_A;
#else
  uint8_t blob[17];
  if (!prefs.isKey("key") || prefs.getBytes("key", blob, 17) != 17 || blob[0] == 0) return false;
  keyVer = blob[0];
  memcpy(master, blob + 1, 16);
  memset(blob, 0, sizeof(blob));
#endif
  uint8_t kEnc[16], kMac[16];
  speckDeriveKeys(master, kEnc, kMac);
  encC.setKey(kEnc);
  macC.setKey(kMac);
  memset(master, 0, sizeof(master)); memset(kEnc, 0, sizeof(kEnc)); memset(kMac, 0, sizeof(kMac));
  return true;
}

// ---------------------------------------------------------------- counter (nonce safety)

static bool persistLimit(uint64_t limit) {
  if (prefs.putULong64("ctr", limit) != sizeof(uint64_t)) return false;
  return prefs.getULong64("ctr", 0) == limit;
}

static uint64_t storedCounterStart() { return prefs.getULong64("ctr", 1); }

// Reserve a block so a reboot never reuses a value: NVS always holds a value above every
// counter that has been or will be used before the next reservation.
static void counterInit(bool fromDeepSleep) {
#ifdef NONCE_REUSE_TEST
  (void)fromDeepSleep;
  nextCtr = 1; limitCtr = UINT64_MAX;
  Serial.println("WARNING: NONCE_REUSE_TEST build. Counter restarts at 1 on every boot (unsafe on purpose).");
  Serial.println("BOOT reserved=1-1 (nonce reuse test)");
  return;
#else
  uint64_t stored = storedCounterStart();
  if (fromDeepSleep && rtcLimitCtr == stored && rtcNextCtr >= 1 && rtcNextCtr <= rtcLimitCtr) {
    nextCtr = rtcNextCtr;
    limitCtr = rtcLimitCtr;
    Serial.printf("WAKE next=%s limit=%s\n", u64str(nextCtr).c_str(), u64str(limitCtr).c_str());
    return;
  }
  nextCtr = stored;
  limitCtr = stored + COUNTER_BLOCK;
  if (!persistLimit(limitCtr)) fatal("cannot persist counter block in NVS");
  rtcNextCtr = nextCtr;
  rtcLimitCtr = limitCtr;
  rtcMagic = RTC_MAGIC;
  Serial.printf("BOOT reserved=%s-%s\n", u64str(nextCtr).c_str(), u64str(limitCtr - 1).c_str());
#endif
}

static bool takeCounter(uint64_t& out) {
  if (nextCtr >= limitCtr) {
    if (!persistLimit(limitCtr + COUNTER_BLOCK)) return false;
    limitCtr += COUNTER_BLOCK;
    Serial.printf("RESERVE limit=%s\n", u64str(limitCtr).c_str());
  }
  out = nextCtr++;
  rtcNextCtr = nextCtr;
  rtcLimitCtr = limitCtr;
  rtcMagic = RTC_MAGIC;
  return true;
}

// ---------------------------------------------------------------- network

static void loadWifiCredentials() {
  wifiSsid = prefs.isKey("ssid") ? prefs.getString("ssid") : String(WIFI_SSID);
  wifiPass = prefs.isKey("pass") ? prefs.getString("pass") : String(WIFI_PASS);
}

static bool connectWifi(uint32_t timeoutMs = 20000) {
  if (WiFi.status() == WL_CONNECTED) return true;
  if (!wifiStarted) {
    WiFi.mode(WIFI_STA);
    WiFi.begin(wifiSsid.c_str(), wifiPass.c_str());
    wifiStarted = true;
  } else {
    WiFi.reconnect();
  }
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < timeoutMs) delay(300);
  if (WiFi.status() != WL_CONNECTED) { Serial.println("Wi-Fi connect failed"); return false; }
  configTime(0, 0, "pool.ntp.org", "time.google.com");
  return true;
}

static bool waitForTime(uint32_t timeoutMs = 30000) {
  uint32_t t0 = millis();
  while (!timeValid() && millis() - t0 < timeoutMs) delay(300);   // wait for NTP
  return timeValid();
}

static void secureClient(WiFiClientSecure& cl) {
  if (SB_ROOT_CA) cl.setCACert(SB_ROOT_CA);
  else cl.setInsecure();   // TEST ONLY: set SB_ROOT_CA in config.h
}

static bool login() {
  WiFiClientSecure cl; secureClient(cl);
  HTTPClient http;
  http.begin(cl, String(SB_URL) + "/auth/v1/token?grant_type=password");
  http.addHeader("apikey", SB_ANON);
  http.addHeader("Content-Type", "application/json");
  JsonDocument req;
  req["email"] = DEV_EMAIL;
  req["password"] = DEV_PASS;
  String body; serializeJson(req, body);
  int code = http.POST(body);
  bool ok = false;
  if (code == 200) {
    JsonDocument d;
    if (!deserializeJson(d, http.getString())) {
      const char* tok = d["access_token"];
      uint32_t expiresIn = d["expires_in"] | 3600;
      if (tok && *tok) {
        accessToken = tok;
        tokenExp = (uint32_t)time(nullptr) + expiresIn;
        ok = true;
      }
    }
  }
  if (!ok) Serial.printf("login failed: HTTP %d\n", code);
  http.end();
  if (ok && accessToken.length() < sizeof(rtcToken)) {
    strcpy(rtcToken, accessToken.c_str());
    rtcTokenExp = tokenExp;
  } else {
    rtcToken[0] = 0;
  }
  return ok;
}

static bool ensureToken() {
  if (accessToken.length() && (uint32_t)time(nullptr) + 60 < tokenExp) return true;
  return login();
}

static void clearToken() { accessToken = ""; tokenExp = 0; rtcToken[0] = 0; }

// ---------------------------------------------------------------- queue and upload

static void enqueue(uint64_t ctr, const uint8_t* pkt) {
  if (rtcQueueLen >= QUEUE_CAP) {
    memmove(rtcQueue, rtcQueue + 1, sizeof(QueuedPacket) * (QUEUE_CAP - 1));
    rtcQueueLen--;
    Serial.println("queue full: oldest packet dropped (the app will show a gap)");
  }
  rtcQueue[rtcQueueLen].ctr = ctr;
  rtcQueue[rtcQueueLen].kv = keyVer;
  memcpy(rtcQueue[rtcQueueLen].pkt, pkt, PACKET_LEN);
  rtcQueueLen++;
}

static String queueBody() {
  String body = "[";
  for (uint8_t i = 0; i < rtcQueueLen; i++) {
    if (i) body += ",";
    body += "{\"device_id\":\""; body += DEVICE_ID;
    body += "\",\"counter\":"; body += u64str(rtcQueue[i].ctr);
    body += ",\"key_version\":"; body += String(rtcQueue[i].kv);
    body += ",\"payload\":\""; body += base64(rtcQueue[i].pkt, PACKET_LEN);
    body += "\"}";
  }
  body += "]";
  return body;
}

static int postReadings(const String& body) {
  WiFiClientSecure cl; secureClient(cl);
  HTTPClient http;
  http.begin(cl, String(SB_URL) + "/rest/v1/readings");
  http.addHeader("apikey", SB_ANON);
  http.addHeader("Authorization", "Bearer " + accessToken);
  http.addHeader("Content-Type", "application/json");
  http.addHeader("Prefer", "return=minimal");
  int code = http.POST(body);
  if (code >= 400) Serial.printf("server said: %s\n", http.getString().c_str());
  http.end();
  return code;
}

static void sendQueue() {
  if (!rtcQueueLen) return;
  if (!connectWifi()) return;                       // keep the queue, retry next cycle
  String body = queueBody();
  for (int attempt = 0; attempt < 2; attempt++) {
    if (!ensureToken()) return;
    int code = postReadings(body);
    Serial.printf("POST -> %d (%u packet%s)\n", code, rtcQueueLen, rtcQueueLen == 1 ? "" : "s");
    if (code == 201 || code == 200 || code == 204) { rtcQueueLen = 0; return; }
    if (code == 401) { clearToken(); continue; }     // token expired: log in again once
    if (code == 409) {
      // unique(device_id, counter) hit. Normal only if a previous POST succeeded but its
      // response was lost; the power-loss test checks the database for real repeats.
      prefs.putULong("dup409", prefs.getULong("dup409", 0) + 1);
      Serial.println("duplicate counter rejected by the database");
      rtcQueueLen = 0;
      return;
    }
    if (code >= 400 && code < 500) {
      Serial.println("insert rejected (RLS: device revoked, wrong DEVICE_ID or device user not linked)");
      rtcQueueLen = 0;
      return;
    }
    return;                                          // network error or 5xx: retry next cycle
  }
}

// ---------------------------------------------------------------- sensor reading

static bool dhtReadingOk(float h, float t) {
  return !isnan(h) && !isnan(t) && h >= 0.0f && h <= 100.0f && t >= -40.0f && t <= 80.0f;
}

static bool tryDhtType(uint8_t type) {
  if (dht) { delete dht; dht = nullptr; }
  dht = new DHT(DHT_PIN, type);
  dht->begin();
  delay(2000);   // first sample after power-up is unreliable
  float h = dht->readHumidity();
  float t = dht->readTemperature();
  if (!dhtReadingOk(h, t)) {
    // one retry after another settle period
    delay(2200);
    h = dht->readHumidity();
    t = dht->readTemperature();
  }
  if (dhtReadingOk(h, t)) {
    dhtTypeUsed = type;
    Serial.printf("DHT%d OK on GPIO %d: %.1f %%RH  %.1f C\n", (int)type, DHT_PIN, h, t);
    return true;
  }
  Serial.printf("DHT%d failed on GPIO %d (raw hum=%.1f temp=%.1f)\n", (int)type, DHT_PIN, h, t);
  return false;
}

static void initDht() {
  pinMode(DHT_PIN, INPUT_PULLUP);   // helps if the module has no onboard resistor
#if DHT_TYPE == 0
  if (tryDhtType(DHT22)) return;
  if (tryDhtType(DHT11)) return;
  Serial.printf("No working DHT on GPIO %d. Check wiring: VCC->3.3V, GND->GND, DATA->GPIO %d (+10k to 3.3V if bare sensor).\n",
                DHT_PIN, DHT_PIN);
#elif DHT_TYPE == 11
  tryDhtType(DHT11);
#else
  tryDhtType(DHT22);
#endif
}

static void takeReading() {
  if (!dht) { Serial.println("sensor not initialised"); return; }
  uint32_t tRead = micros();
  float h = dht->readHumidity(), t = dht->readTemperature();
  // DHT valid ranges are roughly 0..100 %RH and -40..80 °C. Values outside that (or NaN)
  // mean wiring / wrong sensor type / missing pull-up — do not encrypt and upload them.
  if (!dhtReadingOk(h, t)) {
    Serial.printf("sensor read failed (raw hum=%.1f temp=%.1f). Check DHT on GPIO %d\n",
                  h, t, DHT_PIN);
    return;
  }
  if (!timeValid()) { Serial.println("clock not set yet, reading skipped"); return; }

  uint64_t ctr;
  if (!takeCounter(ctr)) fatal("cannot reserve counter block in NVS");
  uint8_t pkt[PACKET_LEN];
  uint32_t ts = (uint32_t)time(nullptr);
  int16_t hum = (int16_t)lroundf(h * 100), tmp = (int16_t)lroundf(t * 100);
  uint32_t t0 = micros();
  buildPacket(pkt, encC, macC, DEVICE_NO, keyVer, ts, hum, tmp, ctr);
  uint32_t cryptoUs = micros() - t0;
#if LOG_PACKETS
  Serial.printf("PKT ctr=%s kv=%u ts=%lu  %.1f %%RH  %.1f C  crypto_us=%lu read_us=%lu b64=%s\n",
                u64str(ctr).c_str(), keyVer, (unsigned long)ts, h, t,
                (unsigned long)cryptoUs, (unsigned long)(t0 - tRead), base64(pkt, PACKET_LEN).c_str());
#else
  (void)cryptoUs; (void)tRead;
#endif
  enqueue(ctr, pkt);
}

// ---------------------------------------------------------------- setup mode (Stage B/C/D)

static String infoJson() {
  String s = "{\"dev\":"; s += String(DEVICE_NO);
  s += ",\"kv\":"; s += String(storedKeyVersion());
  s += ",\"next_counter\":"; s += u64str(storedCounterStart());
  s += "}";
  return s;
}

static int provisionError(String& resp, int code, const String& msg) {
  JsonDocument d; d["ok"] = false; d["error"] = msg;
  resp = ""; serializeJson(d, resp);
  return code;
}

// Payload (also the QR text): {"v":1,"dev":1,"kv":2,"key":"<32 hex>","ssid":"...","pass":"..."}
static int applyProvisioning(const String& json, String& resp) {
  JsonDocument d;
  if (deserializeJson(d, json)) return provisionError(resp, 400, "invalid JSON");
  if ((d["v"] | 0) != 1) return provisionError(resp, 400, "unsupported payload version");
  uint32_t dev = d["dev"] | 0UL;
  if (dev != DEVICE_NO)
    return provisionError(resp, 400, "payload is for device_no " + String(dev) + ", this is device_no " + String(DEVICE_NO));
  int kv = d["kv"] | 0;
  if (kv < 1 || kv > 255) return provisionError(resp, 400, "kv must be 1..255");
  uint8_t current = storedKeyVersion();
  if (current && kv <= current)
    return provisionError(resp, 409, "kv must be greater than the current key_version " + String(current));
  uint8_t blob[17];
  if (!parseHexKey(d["key"] | "", blob + 1)) return provisionError(resp, 400, "key must be 32 hex characters");
  bool allZero = true;
  for (int i = 1; i < 17; i++) allZero &= blob[i] == 0;
  if (allZero) return provisionError(resp, 400, "all-zero key rejected");
  const char* ssid = d["ssid"] | "";
  const char* pass = d["pass"] | "";
  if (strlen(ssid) > 32 || strlen(pass) > 63) return provisionError(resp, 400, "Wi-Fi SSID/password too long");

  blob[0] = (uint8_t)kv;
  uint8_t check[17];
  bool ok = prefs.putBytes("key", blob, 17) == 17 && prefs.getBytes("key", check, 17) == 17 &&
            memcmp(blob, check, 17) == 0;
  memset(blob, 0, sizeof(blob)); memset(check, 0, sizeof(check));
  if (!ok) return provisionError(resp, 500, "NVS write failed");
  if (*ssid) { prefs.putString("ssid", ssid); prefs.putString("pass", pass); }

  // next_counter: every packet sent with this key will use a counter >= this value, so the app
  // can reject packets under older keys from here on (stale key).
  resp = "{\"ok\":true,\"dev\":"; resp += String(DEVICE_NO);
  resp += ",\"kv\":"; resp += String(kv);
  resp += ",\"next_counter\":"; resp += u64str(storedCounterStart());
  resp += "}";
  Serial.printf("PROVISIONED kv=%d, rebooting\n", kv);
  return 200;
}

[[noreturn]] static void runSetupMode() {
  char apName[33];
  snprintf(apName, sizeof(apName), "HumMon-Setup-%lu", (unsigned long)DEVICE_NO);
  WiFi.mode(WIFI_AP);
  if (!WiFi.softAP(apName, SETUP_AP_PASS)) fatal("softAP failed (SETUP_AP_PASS needs 8+ characters)");
  Serial.printf("SETUP MODE: join Wi-Fi \"%s\" and send the key from the app (http://%s/provision),\n",
                apName, WiFi.softAPIP().toString().c_str());
  Serial.println("or paste the provisioning JSON (the QR text) here and press Enter.");

  WebServer server(80);
  server.on("/info", HTTP_GET, [&]() { server.send(200, "application/json", infoJson()); });
  server.on("/provision", HTTP_POST, [&]() {
    String resp;
    int code = applyProvisioning(server.arg("plain"), resp);
    server.send(code, "application/json", resp);
    if (code == 200) { delay(1500); ESP.restart(); }
  });
  server.begin();

  String line;
  while (true) {
    server.handleClient();
    while (Serial.available()) {
      char c = (char)Serial.read();
      if (c == '\n' || c == '\r') {
        if (line.length()) {
          String resp;
          int code = applyProvisioning(line, resp);
          Serial.println(resp);
          line = "";
          if (code == 200) { delay(500); ESP.restart(); }
        }
      } else if (line.length() < 600) {
        line += c;
      }
    }
    delay(2);
  }
}

#if !KEY_STAGE_A
// Hold BOOT (GPIO0) for 1 s, or type "setup" + Enter, within 3 s after reset.
static bool setupRequested() {
  Serial.println("Hold BOOT or type 'setup' within 3 s to enter setup mode...");
  uint32_t t0 = millis(), heldSince = 0;
  String typed;
  while (millis() - t0 < 3000) {
    if (digitalRead(BOOT_BUTTON_PIN) == LOW) {
      if (!heldSince) heldSince = millis();
      else if (millis() - heldSince > 1000) return true;
    } else {
      heldSince = 0;
    }
    while (Serial.available()) {
      char c = (char)Serial.read();
      if (c == '\n' || c == '\r') { if (typed == "setup") return true; typed = ""; }
      else if (typed.length() < 16) typed += c;
    }
    delay(20);
  }
  return false;
}
#endif

// ---------------------------------------------------------------- main

#if USE_DEEP_SLEEP
[[noreturn]] static void deepSleep() {
  uint32_t awake = millis();
  uint64_t sleepMs = READ_INTERVAL_MS > awake ? READ_INTERVAL_MS - awake : 1000;
  WiFi.disconnect(true);
  WiFi.mode(WIFI_OFF);
  Serial.flush();
  esp_sleep_enable_timer_wakeup(sleepMs * 1000ULL);
  esp_deep_sleep_start();
}
#endif

void setup() {
  Serial.begin(115200);
  delay(200);
  bool fromDeepSleep = esp_sleep_get_wakeup_cause() == ESP_SLEEP_WAKEUP_TIMER && rtcMagic == RTC_MAGIC;
  if (!fromDeepSleep) { rtcMagic = 0; rtcQueueLen = 0; rtcToken[0] = 0; rtcTokenExp = 0; }

  if (!prefs.begin("sec", false)) fatal("NVS open failed");
  Serial.printf("\nHumMon device_no=%lu stage=%s dup409=%lu\n", (unsigned long)DEVICE_NO,
                KEY_STAGE_A ? "A (hard-coded test key)" : "B+ (NVS key)", (unsigned long)prefs.getULong("dup409", 0));
  pinMode(BOOT_BUTTON_PIN, INPUT_PULLUP);

#if !KEY_STAGE_A
  if (!fromDeepSleep && setupRequested()) runSetupMode();
#endif
  if (!loadKeys()) {
    Serial.println("No key in NVS yet.");
    runSetupMode();
  }
  Serial.printf("key_ver=%u\n", keyVer);
  if (!SB_ROOT_CA) Serial.println("WARNING: TLS certificate not verified (SB_ROOT_CA is nullptr). Test only.");

  loadWifiCredentials();
  counterInit(fromDeepSleep);
  initDht();
  if (fromDeepSleep && rtcToken[0]) { accessToken = rtcToken; tokenExp = rtcTokenExp; }

  if (!timeValid()) {
    while (!connectWifi() || !waitForTime()) {
#if USE_DEEP_SLEEP
      Serial.println("no Wi-Fi/NTP, sleeping and retrying");
      deepSleep();
#else
      Serial.println("no Wi-Fi/NTP yet, retrying");
      delay(5000);
#endif
    }
  }
}

void loop() {
#if USE_DEEP_SLEEP
  takeReading();
  if (rtcQueueLen >= BATCH_SIZE) sendQueue();
  deepSleep();
#else
  uint32_t start = millis();
  takeReading();
  if (rtcQueueLen >= BATCH_SIZE) sendQueue();
  while (millis() - start < READ_INTERVAL_MS) delay(100);
#endif
}
