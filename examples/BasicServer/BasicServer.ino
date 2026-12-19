/*
 * BasicServer — a one-per-type showcase: one writable variable of every
 * builtin scalar the library supports (Boolean, Byte, UInt16, Int16,
 * Int32, UInt32, Float) in a custom PROGMEM address space.
 *
 * A rotating counter updates all seven values once per second so any
 * subscribed client (UaExpert Data Access View) shows live data for
 * every type.
 */
#include <SPI.h>
#include <Ethernet.h>
#include <MicroOpcUa.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0x08 };
IPAddress ip(192, 168, 0, 179);

// One variable per supported builtin type (vidx = value-table slot)
static const ua_node_t UA_PROGMEM nodes[] = {
    UA_NODE_OBJECT(0, 84,   "Root",        0xFF),      // [0] Root
    UA_NODE_OBJECT(0, 85,   "Objects",     0),         // [1] Objects
    UA_NODE_OBJECT(1, 3000, "BasicTypes",  1),         // [2] BasicTypes
    UA_NODE_VAR_RW(1, 3001, "BoolValue",   2, UA_VT_BOOL,   0),   // [3]
    UA_NODE_VAR_RW(1, 3002, "ByteValue",   2, UA_VT_BYTE,   1),   // [4]
    UA_NODE_VAR_RW(1, 3003, "UInt16Value", 2, UA_VT_UINT16, 2),   // [5]
    UA_NODE_VAR_RW(1, 3004, "Int16Value",  2, UA_VT_INT16,  3),   // [6]
    UA_NODE_VAR_RW(1, 3005, "UInt32Value", 2, UA_VT_UINT32, 4),   // [7]
    UA_NODE_VAR_RW(1, 3006, "Int32Value",  2, UA_VT_INT32,  5),   // [8]
    UA_NODE_VAR_RW(1, 3007, "FloatValue",  2, UA_VT_FLOAT,  6),   // [9]
};

static const uint8_t NODE_COUNT = sizeof(nodes) / sizeof(nodes[0]);

// Live-variable storage (values + quality), indexed by vidx
static uint32_t varValues[8];
static uint8_t  varQuality[8];

EthernetServer tcpServer(4840);
OpcUaServer opcua;
static uint32_t lastUpdateMs = 0;
static uint16_t tick = 0;

void setup() {
    pinMode(4, OUTPUT);
    digitalWrite(4, HIGH);   // deselect SD card on Ethernet shield
    delay(500);              // allow W5100/W5500 power-on reset (UNO R4)
    Ethernet.init(10);       // explicit CS pin for UNO R4 Minima
    Ethernet.begin(mac, ip);
    tcpServer.begin();

    opcua.begin(Ethernet.localIP());
    opcua.setVariableStorage(varValues, varQuality);
    opcua.setAddressSpace(nodes, NODE_COUNT);

    // Representative starting values for each type
    opcua.setBool(0, true);
    opcua.setByte(1, 255);          // max Byte
    opcua.setUInt16(2, 65535);      // max UInt16
    opcua.setInt16(3, -32768);      // min Int16
    opcua.setUInt32(4, 4000000000u);
    opcua.setInt32(5, -123456);
    opcua.setFloat(6, 3.14f);
}

void loop() {
    opcua.poll(tcpServer);

    // Rotate every value once per second so subscribed clients see
    // live data for every type
    uint32_t now = millis();
    if (now - lastUpdateMs >= 1000) {
        lastUpdateMs = now;
        tick++;

        opcua.setBool(0, (tick & 1u) != 0u);
        opcua.setByte(1, (uint8_t)(tick * 7u));
        opcua.setUInt16(2, (uint16_t)(tick * 111u));
        opcua.setInt16(3, (int16_t)(tick * 333u));
        opcua.setUInt32(4, (uint32_t)tick * 100000u);
        opcua.setInt32(5, -(int32_t)tick * 4321u);
        opcua.setFloat(6, (float)tick / 4.0f);
    }
}
