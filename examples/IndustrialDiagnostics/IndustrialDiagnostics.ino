/*
 * IndustrialDiagnostics — 24/7 operation with the AVR hardware
 * watchdog, configurable timeouts and keep-alives, status LEDs,
 * lastError() logging, and dropping the active client on a local
 * E-stop input.
 */
#ifdef __AVR__
#include <avr/wdt.h>
#endif
#include <SPI.h>
#include <Ethernet.h>
#include <MicroOpcUa.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0x05 };
IPAddress ip(192, 168, 0, 177);

const uint8_t LED_CONN_PIN  = 6;
const uint8_t LED_SESS_PIN  = 7;
const uint8_t ESTOP_BTN_PIN = 8;  // Active-LOW momentary button to GND

EthernetServer tcpServer(4840);
// Live-variable storage (values + quality), indexed by vidx
static uint32_t varValues[8];
static uint8_t  varQuality[8];

OpcUaServer opcua;

void setup() {
#ifdef __AVR__
    wdt_disable();
#endif

    pinMode(LED_CONN_PIN, OUTPUT);
    pinMode(LED_SESS_PIN, OUTPUT);
    pinMode(ESTOP_BTN_PIN, INPUT_PULLUP);

    Serial.begin(115200);
    pinMode(4, OUTPUT);
    digitalWrite(4, HIGH);   // deselect SD card on Ethernet shield
    delay(500);              // allow W5100/W5500 power-on reset (UNO R4)
    Ethernet.init(10);       // explicit CS pin for UNO R4 Minima
    Ethernet.begin(mac, ip);
    tcpServer.begin();

    opcua.begin(Ethernet.localIP());
    opcua.setVariableStorage(varValues, varQuality);
    opcua.setPublishInterval(250);   // 250 ms publish tick
    opcua.setKeepAliveCount(20);     // Keep-alive every 5 s (20 * 250 ms)
    opcua.setIdleTimeout(60000);     // Reap dead client after 60 s

    // Room for all I/O points of a Controllino MAXI in UaExpert's
    // Data Access View (the built-in fallback holds 8 items).
    static ua_mon_item_t monItems[34];
    opcua.setMonitoredItemStorage(monItems);

    Serial.print(F("OPC UA server ready on "));
    Serial.println(Ethernet.localIP());

#ifdef __AVR__
    wdt_enable(WDTO_4S);
#endif
}

void loop() {
#ifdef __AVR__
    wdt_reset();
#endif
    opcua.poll(tcpServer);

    // Status LEDs for TCP connection and active OPC UA session
    digitalWrite(LED_CONN_PIN, opcua.isConnected() ? HIGH : LOW);
    digitalWrite(LED_SESS_PIN, opcua.hasSession()  ? HIGH : LOW);

    // Report any protocol ERR or ServiceFault codes to Serial
    uint32_t err = opcua.lastError();
    if (err != 0u) {
        Serial.print(F("OPC UA error: 0x"));
        Serial.println(err, HEX);
        opcua.clearLastError();
    }

    // Local E-stop: drop client immediately
    if (digitalRead(ESTOP_BTN_PIN) == LOW && opcua.isConnected()) {
        Serial.println(F("E-stop active: disconnecting client"));
        opcua.disconnect();
    }
}
