/*
 * ControllinoMaxi — all 34 I/O points of a Controllino MAXI as OPC UA
 * nodes: 10 relays (R0-R9), 12 digital outputs (D0-D11), 10 analog
 * inputs (A0-A9) and 2 interrupt inputs (IN0-IN1).
 *
 * Uses OpcUaServerSized<34> (built-in variable & monitored-item storage),
 * implicit UA_OBJECTS roots, NS1 shorthand macros and setCredentials().
 * Remove or comment out setCredentials(...) to run in anonymous mode.
 *
 * Select CONTROLLINO MAXI under Tools -> Board before compiling so
 * Controllino.h resolves the right pin macros.
 */
#include <SPI.h>
#include <Ethernet.h>
#include <Controllino.h>
#include <MicroOpcUa.h>

// ── Network & Server ─────────────────────────────────────────────────────────
byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED };
IPAddress ip(192, 168, 0, 179);

EthernetServer       tcpServer(4840);
OpcUaServerSized<34> opcua;

// ── Pin Map (indexed directly by vidx: 0..9 R, 10..21 D, 22..31 A, 32..33 IN)
static const uint8_t ioPins[34] = {
    // Relays (vidx 0..9)
    CONTROLLINO_R0,  CONTROLLINO_R1,  CONTROLLINO_R2,  CONTROLLINO_R3,  CONTROLLINO_R4,
    CONTROLLINO_R5,  CONTROLLINO_R6,  CONTROLLINO_R7,  CONTROLLINO_R8,  CONTROLLINO_R9,
    // Digital Outputs (vidx 10..21)
    CONTROLLINO_D0,  CONTROLLINO_D1,  CONTROLLINO_D2,  CONTROLLINO_D3,  CONTROLLINO_D4,
    CONTROLLINO_D5,  CONTROLLINO_D6,  CONTROLLINO_D7,  CONTROLLINO_D8,  CONTROLLINO_D9,
    CONTROLLINO_D10, CONTROLLINO_D11,
    // Analog Inputs (vidx 22..31)
    CONTROLLINO_A0,  CONTROLLINO_A1,  CONTROLLINO_A2,  CONTROLLINO_A3,  CONTROLLINO_A4,
    CONTROLLINO_A5,  CONTROLLINO_A6,  CONTROLLINO_A7,  CONTROLLINO_A8,  CONTROLLINO_A9,
    // Interrupt Inputs (vidx 32..33)
    CONTROLLINO_IN0, CONTROLLINO_IN1
};

// ── OPC UA Address Space (PROGMEM) ───────────────────────────────────────────
enum Folder : uint8_t { F_RELAYS = 0, F_DOUTS, F_AINS, F_INTS };

static const ua_node_t UA_PROGMEM nodes[] = {
    UA_FOLDER(1000, "Relays",          UA_OBJECTS),
    UA_FOLDER(2000, "DigitalOutputs",  UA_OBJECTS),
    UA_FOLDER(3000, "AnalogInputs",    UA_OBJECTS),
    UA_FOLDER(4000, "InterruptInputs", UA_OBJECTS),

    UA_BOOL_RW(1001, "R0",  F_RELAYS,  0),  UA_BOOL_RW(1002, "R1",  F_RELAYS,  1),
    UA_BOOL_RW(1003, "R2",  F_RELAYS,  2),  UA_BOOL_RW(1004, "R3",  F_RELAYS,  3),
    UA_BOOL_RW(1005, "R4",  F_RELAYS,  4),  UA_BOOL_RW(1006, "R5",  F_RELAYS,  5),
    UA_BOOL_RW(1007, "R6",  F_RELAYS,  6),  UA_BOOL_RW(1008, "R7",  F_RELAYS,  7),
    UA_BOOL_RW(1009, "R8",  F_RELAYS,  8),  UA_BOOL_RW(1010, "R9",  F_RELAYS,  9),

    UA_BOOL_RW(2001, "D0",  F_DOUTS,  10),  UA_BOOL_RW(2002, "D1",  F_DOUTS,  11),
    UA_BOOL_RW(2003, "D2",  F_DOUTS,  12),  UA_BOOL_RW(2004, "D3",  F_DOUTS,  13),
    UA_BOOL_RW(2005, "D4",  F_DOUTS,  14),  UA_BOOL_RW(2006, "D5",  F_DOUTS,  15),
    UA_BOOL_RW(2007, "D6",  F_DOUTS,  16),  UA_BOOL_RW(2008, "D7",  F_DOUTS,  17),
    UA_BOOL_RW(2009, "D8",  F_DOUTS,  18),  UA_BOOL_RW(2010, "D9",  F_DOUTS,  19),
    UA_BOOL_RW(2011, "D10", F_DOUTS,  20),  UA_BOOL_RW(2012, "D11", F_DOUTS,  21),

    UA_UINT16_RO(3001, "A0", F_AINS,  22),  UA_UINT16_RO(3002, "A1", F_AINS,  23),
    UA_UINT16_RO(3003, "A2", F_AINS,  24),  UA_UINT16_RO(3004, "A3", F_AINS,  25),
    UA_UINT16_RO(3005, "A4", F_AINS,  26),  UA_UINT16_RO(3006, "A5", F_AINS,  27),
    UA_UINT16_RO(3007, "A6", F_AINS,  28),  UA_UINT16_RO(3008, "A7", F_AINS,  29),
    UA_UINT16_RO(3009, "A8", F_AINS,  30),  UA_UINT16_RO(3010, "A9", F_AINS,  31),

    UA_BOOL_RO(4001, "IN0", F_INTS,   32),  UA_BOOL_RO(4002, "IN1", F_INTS,   33),
};

static void onOpcUaWrite(uint8_t vidx, uint32_t raw, void *) {
    if (vidx < 22u) {
        digitalWrite(ioPins[vidx], raw ? HIGH : LOW);
    }
}

void setup() {
    for (uint8_t i = 0;  i < 22; i++) { pinMode(ioPins[i], OUTPUT); digitalWrite(ioPins[i], LOW); }
    for (uint8_t i = 22; i < 34; i++) { pinMode(ioPins[i], INPUT); }

    Ethernet.begin(mac, ip);
    tcpServer.begin();

    opcua.begin(Ethernet.localIP());
    opcua.setIdentity("urn:controllino:maxi:opcua", "ControllinoMaxi");
    opcua.setCredentials("admin", "controllino");
    opcua.setAddressSpace(nodes);
    opcua.onWrite(onOpcUaWrite);
    opcua.setPublishInterval(100);
}

void loop() {
    opcua.poll(tcpServer);

    static uint32_t lastSample = 0;
    uint32_t now = millis();
    if (now - lastSample >= 50) {
        lastSample = now;
        for (uint8_t i = 22; i < 32; i++) opcua.setUInt16(i, (uint16_t)analogRead(ioPins[i]));
        for (uint8_t i = 32; i < 34; i++) opcua.setBool(i, digitalRead(ioPins[i]) != LOW);
    }
}