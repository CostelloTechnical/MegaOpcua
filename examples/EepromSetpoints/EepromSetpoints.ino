/*
 * EepromSetpoints — persists client-written setpoints (Int16Value and
 * FloatValue) to the Mega's 4 KB EEPROM using a dirty flag so writes
 * happen cleanly in loop() and survive power cycles.
 */
#include <EEPROM.h>
#include <SPI.h>
#include <Ethernet.h>
#include <MicroOpcUa.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0x06 };
IPAddress ip(192, 168, 0, 177);

static const uint32_t CFG_MAGIC = 0x4D454741UL;  // "MEGA"
static const int      CFG_ADDR  = 0;

struct Setpoints {
    uint32_t magic;
    int16_t  tempLimit;  // Index 1: Int16Value
    float    pidGain;    // Index 4: FloatValue
};

EthernetServer tcpServer(4840);
// Live-variable storage (values + quality), indexed by vidx
static uint32_t varValues[8];
static uint8_t  varQuality[8];

OpcUaServer opcua;
static Setpoints cfg;
static bool eepromDirty = false;

static void onSetpointWrite(uint8_t vidx, uint32_t raw, void * /*ctx*/) {
    if (vidx == 1) {
        cfg.tempLimit = (int16_t)(uint16_t)raw;
        eepromDirty = true;
    } else if (vidx == 4) {
        memcpy(&cfg.pidGain, &raw, sizeof(cfg.pidGain));
        eepromDirty = true;
    }
}

void setup() {
    EEPROM.get(CFG_ADDR, cfg);
    if (cfg.magic != CFG_MAGIC) {
        // First boot defaults
        cfg.magic     = CFG_MAGIC;
        cfg.tempLimit = 75;
        cfg.pidGain   = 1.25f;
        EEPROM.put(CFG_ADDR, cfg);
    }

    pinMode(4, OUTPUT);
    digitalWrite(4, HIGH);   // deselect SD card on Ethernet shield
    delay(500);              // allow W5100/W5500 power-on reset (UNO R4)
    Ethernet.init(10);       // explicit CS pin for UNO R4 Minima

    Ethernet.begin(mac, ip);
    tcpServer.begin();

    opcua.begin(Ethernet.localIP());
    opcua.setVariableStorage(varValues, varQuality);
    opcua.setInt16(1, cfg.tempLimit);
    opcua.setFloat(4, cfg.pidGain);
    opcua.onWrite(onSetpointWrite);
}

void loop() {
    opcua.poll(tcpServer);

    if (eepromDirty) {
        eepromDirty = false;
        EEPROM.put(CFG_ADDR, cfg);  // Dirty flag throttles writes
    }
}
