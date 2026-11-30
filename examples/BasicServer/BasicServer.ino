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
#include <MegaOpcua.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0x08 };
IPAddress ip(192, 168, 0, 179);

// Flash-resident node names (0 bytes SRAM)
static const char n0[] UA_PROGMEM = "Root";
static const char n1[] UA_PROGMEM = "Objects";
static const char n2[] UA_PROGMEM = "BasicTypes";
static const char n3[] UA_PROGMEM = "BoolValue";
static const char n4[] UA_PROGMEM = "ByteValue";
static const char n5[] UA_PROGMEM = "UInt16Value";
static const char n6[] UA_PROGMEM = "Int16Value";
static const char n7[] UA_PROGMEM = "UInt32Value";
static const char n8[] UA_PROGMEM = "Int32Value";
static const char n9[] UA_PROGMEM = "FloatValue";

static const char * const UA_PROGMEM nodeNames[] = {
    n0, n1, n2, n3, n4, n5, n6, n7, n8, n9
};

// One variable per supported builtin type (vidx = value-table slot)
static const ua_node_t UA_PROGMEM nodes[] = {
    UA_NODE_OBJECT(0, 84,   0, 0xFF),                 // [0] Root
    UA_NODE_OBJECT(0, 85,   1, 0),                    // [1] Objects
    UA_NODE_OBJECT(1, 3000, 2, 1),                    // [2] BasicTypes
    UA_NODE_VAR_RW(1, 3001, 3, 2, UA_VT_BOOL,   0),   // [3] BoolValue
    UA_NODE_VAR_RW(1, 3002, 4, 2, UA_VT_BYTE,   1),   // [4] ByteValue
    UA_NODE_VAR_RW(1, 3003, 5, 2, UA_VT_UINT16, 2),   // [5] UInt16Value
    UA_NODE_VAR_RW(1, 3004, 6, 2, UA_VT_INT16,  3),   // [6] Int16Value
    UA_NODE_VAR_RW(1, 3005, 7, 2, UA_VT_UINT32, 4),   // [7] UInt32Value
    UA_NODE_VAR_RW(1, 3006, 8, 2, UA_VT_INT32,  5),   // [8] Int32Value
    UA_NODE_VAR_RW(1, 3007, 9, 2, UA_VT_FLOAT,  6),   // [9] FloatValue
};

static const uint8_t NODE_COUNT = sizeof(nodes) / sizeof(nodes[0]);

EthernetServer tcpServer(4840);
OpcUaServer opcua;
static uint32_t lastUpdateMs = 0;
static uint16_t tick = 0;

void setup() {
    Ethernet.begin(mac, ip);
    tcpServer.begin();

    opcua.begin(Ethernet.localIP());
    opcua.setAddressSpace(nodes, NODE_COUNT, nodeNames);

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
