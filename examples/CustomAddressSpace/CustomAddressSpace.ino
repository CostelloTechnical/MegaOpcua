/*
 * CustomAddressSpace — replaces the built-in tree with a custom PROGMEM
 * address space using the UA_NODE_* macros, mixing read-only sensors
 * (Float, UInt16) with writable outputs (Bool, Byte), and sets a custom
 * server identity. NS0 metadata nodes are added automatically.
 */
#include <SPI.h>
#include <Ethernet.h>
#include <MegaOpcua.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0x04 };
IPAddress ip(192, 168, 0, 177);

// Flash-resident node names (0 bytes SRAM)
static const char n0[] UA_PROGMEM = "Root";
static const char n1[] UA_PROGMEM = "Objects";
static const char n2[] UA_PROGMEM = "PumpStation";
static const char n3[] UA_PROGMEM = "TankLevelPct";
static const char n4[] UA_PROGMEM = "RawAdc";
static const char n5[] UA_PROGMEM = "PumpEnable";
static const char n6[] UA_PROGMEM = "SpeedPwm";

static const char * const UA_PROGMEM nodeNames[] = {
    n0, n1, n2, n3, n4, n5, n6
};

// Custom PROGMEM address space (NS0 metadata is added automatically)
static const ua_node_t UA_PROGMEM customNodes[] = {
    UA_NODE_OBJECT(0, 84,   0, 0xFF),                // [0] Root
    UA_NODE_OBJECT(0, 85,   1, 0),                   // [1] Objects
    UA_NODE_OBJECT(1, 2000, 2, 1),                   // [2] PumpStation
    UA_NODE_VAR_RO(1, 2001, 3, 2, UA_VT_FLOAT,  0),  // [3] TankLevelPct (RO)
    UA_NODE_VAR_RO(1, 2002, 4, 2, UA_VT_UINT16, 1),  // [4] RawAdc       (RO)
    UA_NODE_VAR_RW(1, 2003, 5, 2, UA_VT_BOOL,   2),  // [5] PumpEnable   (RW)
    UA_NODE_VAR_RW(1, 2004, 6, 2, UA_VT_BYTE,   3),  // [6] SpeedPwm     (RW)
};

static const uint8_t NODE_COUNT =
    sizeof(customNodes) / sizeof(customNodes[0]);

EthernetServer tcpServer(4840);
OpcUaServer opcua;
static uint32_t lastReadMs = 0;

static void onPumpWrite(uint8_t vidx, uint32_t raw, void * /*ctx*/) {
    if (vidx == 2) {
        digitalWrite(LED_BUILTIN, raw != 0u ? HIGH : LOW);
    } else if (vidx == 3) {
        analogWrite(5, (uint8_t)(raw & 0xFFu));
    }
}

void setup() {
    pinMode(LED_BUILTIN, OUTPUT);
    pinMode(5, OUTPUT);

    Ethernet.begin(mac, ip);
    tcpServer.begin();

    opcua.begin(Ethernet.localIP());
    opcua.setIdentity("urn:plant:line1:pumpstation", "Line1PumpStation");
    opcua.setAddressSpace(customNodes, NODE_COUNT, nodeNames);
    opcua.setBool(2, false);
    opcua.setByte(3, 0);
    opcua.onWrite(onPumpWrite);
}

void loop() {
    opcua.poll(tcpServer);

    uint32_t now = millis();
    if (now - lastReadMs >= 500) {
        lastReadMs = now;
        uint16_t adc = (uint16_t)analogRead(A0);
        opcua.setUInt16(1, adc);
        opcua.setFloat(0, (adc * 100.0f) / 1023.0f);
    }
}
