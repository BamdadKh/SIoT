/*
 * One SIoT device reading another's, with nothing in between (roadmap 8.3).
 *
 * This board lights its LED while the *source* device's newest `temp_c` is above
 * a threshold. The two never talk: the source uploads encrypted records, and this
 * board fetches them and opens them with a key the source's owner sealed for it.
 * The server relays ciphertext both ways and can read none of it.
 *
 * ## Before this will run
 *
 * 1. Provision this board and the source device from the SIoT web client.
 * 2. On the **source** device's page, grant this device read access.
 * 3. Copy secrets.example.h to secrets.h and fill it in, then set
 *    SOURCE_DEVICE_ID below to the source's id from its page.
 * 4. `partitions.csv` sits beside this sketch, as for Temperature.
 *
 * ## What an automation must not assume
 *
 * A server cannot forge a reading, but it can hold new ones back, and this board
 * cannot tell. So the rule here is that stale data turns the output *off*: choose
 * which way yours fails before wiring it to anything that matters.
 */

#include <SIoT.h>
#include <WiFi.h>
#include <time.h>

#include "secrets.h"

const char *SERVER_CERT_PEM = SERVER_CERT;

static const char *SOURCE_DEVICE_ID = "paste the source's 22 characters";
static const float THRESHOLD_C = 30.0f;
static const uint32_t CHECK_INTERVAL_MS = 30000;
/* A reading older than this, by the source's own clock, is not acted on. */
static const uint32_t STALE_AFTER_S = 5 * 60;
static const int LED_PIN = 2;

SIoTClient siot;

/* Decided afresh on every check, so that hearing nothing turns the output off. */
static bool tooHot = false;

static void onReading(const SIoTRecord &record) {
  double temperature = 0;
  if (!record.getDouble("temp_c", &temperature)) return;

  const time_t now = time(nullptr);
  const bool fresh = record.timestamp() != 0 && now > (time_t)record.timestamp() - 60 &&
                     now - (time_t)record.timestamp() < (time_t)STALE_AFTER_S;
  Serial.printf("source says %.1f C%s\n", temperature, fresh ? "" : " (stale, ignored)");
  tooHot = fresh && temperature > THRESHOLD_C;
}

void setup() {
  Serial.begin(115200);
  pinMode(LED_PIN, OUTPUT);
  delay(200);

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  const uint32_t wifiStart = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - wifiStart < 20000) delay(400);
  if (WiFi.status() != WL_CONNECTED) {
    Serial.printf("wifi failed, WiFi.status() = %d\n", WiFi.status());
    return;
  }

  /* Needed for the certificate's validity dates, and to judge staleness. */
  configTime(0, 0, "pool.ntp.org");
  const uint32_t ntpStart = millis();
  while (time(nullptr) < 1700000000 && millis() - ntpStart < 10000) delay(200);

  siot.setServer(SERVER_URL, SERVER_CERT_PEM);
  if (!siot.begin()) Serial.printf("SIoT: %s\n", siot.lastError());
}

void loop() {
  if (siot.bootEpoch() == 0 || siot.isDeleted()) {
    delay(10000);
    return;
  }

  /* `Ok` does not mean the handler ran: if none of the newest records opens (the
     source rotated its secret, say) there is nothing to hand over. */
  tooHot = false;
  const SIoTStatus status = siot.readGrantedLatest(SOURCE_DEVICE_ID, onReading);
  if (status != SIoTStatus::Ok) {
    Serial.printf("read failed (%s): %s\n", SIoTStatusName(status), siot.lastError());
  }
  digitalWrite(LED_PIN, tooHot ? HIGH : LOW);
  delay(CHECK_INTERVAL_MS);
}
