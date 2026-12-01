#pragma once
#include <stdint.h>

// Copy this file to config.h and fill in your values:
//   copy firmware\src\config.example.h firmware\src\config.h
// config.h is gitignored so secrets are not pushed.

// ======================= FILL THESE IN =======================

const char* const WIFI_SSID = "YOUR_WIFI_SSID";
const char* const WIFI_PASS = "YOUR_WIFI_PASSWORD";

const char* const SB_URL    = "https://YOURPROJECT.supabase.co";
const char* const SB_ANON   = "YOUR_SUPABASE_ANON_OR_PUBLISHABLE_KEY";

const char* const DEV_EMAIL = "device@example.com";
const char* const DEV_PASS  = "device-password";

const char* const DEVICE_ID = "00000000-0000-0000-0000-000000000000";
const uint32_t DEVICE_NO = 1;

#ifndef KEY_STAGE_A
#define KEY_STAGE_A 1
#endif

const uint8_t MASTER[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
const uint8_t KEY_VER_STAGE_A = 1;

const char* const SETUP_AP_PASS = "change-me-123";

const char* const SB_ROOT_CA = nullptr;

const int DHT_PIN = 4;
// 22 = DHT22/AM2302, 11 = DHT11. 0 = auto-detect.
#ifndef DHT_TYPE
#define DHT_TYPE 11
#endif
const int BOOT_BUTTON_PIN = 0;

#ifdef POWER_TEST
const uint32_t READ_INTERVAL_MS = 5000;
#else
const uint32_t READ_INTERVAL_MS = 60000;
#endif

#ifndef USE_DEEP_SLEEP
#define USE_DEEP_SLEEP 0
#endif
#ifndef BATCH_SIZE
#define BATCH_SIZE 1
#endif

#define LOG_PACKETS 1
