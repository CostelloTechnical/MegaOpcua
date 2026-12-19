/*
 * ControllinoMega — all 61 I/O points of a Controllino MEGA as OPC UA
 * nodes: 16 relays (R0-R15), 24 digital outputs (D0-D23), 16 analog
 * inputs (A0-A15) and 5 digital/interrupt inputs (I16-I18, IN0-IN1).
 *
 * Uses OpcUaServerSized<61> (built-in variable & monitored-item storage),
 * implicit UA_OBJECTS roots, NS1 shorthand macros and setCredentials().
 * Remove or comment out setCredentials(...) to run in anonymous mode.
 * Use <61, 34> instead of <61> to save ~460 B SRAM if monitoring <= 34
 * items at once.
 *
 * Folders are capped at <= 12 variables so UaExpert folder drag-and-drop
 * stays within UA_READ_MAX_TARGETS (128) and preserves inline boolean
 * checkboxes.
 *
 * Select CONTROLLINO MEGA under Tools -> Board before compiling so
 * Controllino.h resolves the right pin macros.
 */
#include <SPI.h>
#include <Ethernet.h>
#include <Controllino.h>
#include <MicroOpcUa.h>

// ── Network & Server ─────────────────────────────────────────────────────────
byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xEE };
IPAddress ip(192, 168, 0, 180);

EthernetServer       tcpServer(4840);
OpcUaServerSized<61> opcua;   // Use <61, 34> to save ~460 B SRAM if monitoring <= 34 items

// ── Pin Map (indexed directly by vidx: 0..15 R, 16..39 D, 40..55 A, 56..60 DI/IN)
static const uint8_t ioPins[61] = {
    // Relays (vidx 0..15)
    CONTROLLINO_R0,  CONTROLLINO_R1,  CONTROLLINO_R2,  CONTROLLINO_R3,
    CONTROLLINO_R4,  CONTROLLINO_R5,  CONTROLLINO_R6,  CONTROLLINO_R7,
    CONTROLLINO_R8,  CONTROLLINO_R9,  CONTROLLINO_R10, CONTROLLINO_R11,
    CONTROLLINO_R12, CONTROLLINO_R13, CONTROLLINO_R14, CONTROLLINO_R15,
    // Digital Outputs (vidx 16..39)
    CONTROLLINO_D0,  CONTROLLINO_D1,  CONTROLLINO_D2,  CONTROLLINO_D3,
    CONTROLLINO_D4,  CONTROLLINO_D5,  CONTROLLINO_D6,  CONTROLLINO_D7,
    CONTROLLINO_D8,  CONTROLLINO_D9,  CONTROLLINO_D10, CONTROLLINO_D11,
    CONTROLLINO_D12, CONTROLLINO_D13, CONTROLLINO_D14, CONTROLLINO_D15,
    CONTROLLINO_D16, CONTROLLINO_D17, CONTROLLINO_D18, CONTROLLINO_D19,
    CONTROLLINO_D20, CONTROLLINO_D21, CONTROLLINO_D22, CONTROLLINO_D23,
    // Analog Inputs (vidx 40..55)
    CONTROLLINO_A0,  CONTROLLINO_A1,  CONTROLLINO_A2,  CONTROLLINO_A3,
    CONTROLLINO_A4,  CONTROLLINO_A5,  CONTROLLINO_A6,  CONTROLLINO_A7,
    CONTROLLINO_A8,  CONTROLLINO_A9,  CONTROLLINO_A10, CONTROLLINO_A11,
    CONTROLLINO_A12, CONTROLLINO_A13, CONTROLLINO_A14, CONTROLLINO_A15,
    // Digital & Interrupt Inputs (vidx 56..60)
    CONTROLLINO_I16, CONTROLLINO_I17, CONTROLLINO_I18,
    CONTROLLINO_IN0, CONTROLLINO_IN1
};

// ── OPC UA Address Space (PROGMEM) ───────────────────────────────────────────
enum Folder : uint8_t {
    F_RELAYS_LO = 0, F_RELAYS_HI,
    F_DOUTS_LO,      F_DOUTS_HI,
    F_AINS_LO,       F_AINS_HI,
    F_DINS
};

static const ua_node_t UA_PROGMEM nodes[] = {
    UA_FOLDER(1000, "Relays_0_7",       UA_OBJECTS),
    UA_FOLDER(1100, "Relays_8_15",      UA_OBJECTS),
    UA_FOLDER(2000, "DigitalOut_0_11",  UA_OBJECTS),
    UA_FOLDER(2100, "DigitalOut_12_23", UA_OBJECTS),
    UA_FOLDER(3000, "AnalogIn_0_7",     UA_OBJECTS),
    UA_FOLDER(3100, "AnalogIn_8_15",    UA_OBJECTS),
    UA_FOLDER(4000, "DigitalInputs",    UA_OBJECTS),

    // Relays R0..R15 (vidx 0..15)
    UA_BOOL_RW(1001, "R0",  F_RELAYS_LO,  0),  UA_BOOL_RW(1002, "R1",  F_RELAYS_LO,  1),
    UA_BOOL_RW(1003, "R2",  F_RELAYS_LO,  2),  UA_BOOL_RW(1004, "R3",  F_RELAYS_LO,  3),
    UA_BOOL_RW(1005, "R4",  F_RELAYS_LO,  4),  UA_BOOL_RW(1006, "R5",  F_RELAYS_LO,  5),
    UA_BOOL_RW(1007, "R6",  F_RELAYS_LO,  6),  UA_BOOL_RW(1008, "R7",  F_RELAYS_LO,  7),
    UA_BOOL_RW(1009, "R8",  F_RELAYS_HI,  8),  UA_BOOL_RW(1010, "R9",  F_RELAYS_HI,  9),
    UA_BOOL_RW(1011, "R10", F_RELAYS_HI, 10),  UA_BOOL_RW(1012, "R11", F_RELAYS_HI, 11),
    UA_BOOL_RW(1013, "R12", F_RELAYS_HI, 12),  UA_BOOL_RW(1014, "R13", F_RELAYS_HI, 13),
    UA_BOOL_RW(1015, "R14", F_RELAYS_HI, 14),  UA_BOOL_RW(1016, "R15", F_RELAYS_HI, 15),

    // Digital Outputs D0..D23 (vidx 16..39)
    UA_BOOL_RW(2001, "D0",  F_DOUTS_LO,  16),  UA_BOOL_RW(2002, "D1",  F_DOUTS_LO,  17),
    UA_BOOL_RW(2003, "D2",  F_DOUTS_LO,  18),  UA_BOOL_RW(2004, "D3",  F_DOUTS_LO,  19),
    UA_BOOL_RW(2005, "D4",  F_DOUTS_LO,  20),  UA_BOOL_RW(2006, "D5",  F_DOUTS_LO,  21),
    UA_BOOL_RW(2007, "D6",  F_DOUTS_LO,  22),  UA_BOOL_RW(2008, "D7",  F_DOUTS_LO,  23),
    UA_BOOL_RW(2009, "D8",  F_DOUTS_LO,  24),  UA_BOOL_RW(2010, "D9",  F_DOUTS_LO,  25),
    UA_BOOL_RW(2011, "D10", F_DOUTS_LO,  26),  UA_BOOL_RW(2012, "D11", F_DOUTS_LO,  27),
    UA_BOOL_RW(2013, "D12", F_DOUTS_HI,  28),  UA_BOOL_RW(2014, "D13", F_DOUTS_HI,  29),
    UA_BOOL_RW(2015, "D14", F_DOUTS_HI,  30),  UA_BOOL_RW(2016, "D15", F_DOUTS_HI,  31),
    UA_BOOL_RW(2017, "D16", F_DOUTS_HI,  32),  UA_BOOL_RW(2018, "D17", F_DOUTS_HI,  33),
    UA_BOOL_RW(2019, "D18", F_DOUTS_HI,  34),  UA_BOOL_RW(2020, "D19", F_DOUTS_HI,  35),
    UA_BOOL_RW(2021, "D20", F_DOUTS_HI,  36),  UA_BOOL_RW(2022, "D21", F_DOUTS_HI,  37),
    UA_BOOL_RW(2023, "D22", F_DOUTS_HI,  38),  UA_BOOL_RW(2024, "D23", F_DOUTS_HI,  39),

    // Analog Inputs A0..A15 (vidx 40..55, raw 10-bit ADC 0..1023)
    UA_UINT16_RO(3001, "A0",  F_AINS_LO, 40),  UA_UINT16_RO(3002, "A1",  F_AINS_LO, 41),
    UA_UINT16_RO(3003, "A2",  F_AINS_LO, 42),  UA_UINT16_RO(3004, "A3",  F_AINS_LO, 43),
    UA_UINT16_RO(3005, "A4",  F_AINS_LO, 44),  UA_UINT16_RO(3006, "A5",  F_AINS_LO, 45),
    UA_UINT16_RO(3007, "A6",  F_AINS_LO, 46),  UA_UINT16_RO(3008, "A7",  F_AINS_LO, 47),
    UA_UINT16_RO(3009, "A8",  F_AINS_HI, 48),  UA_UINT16_RO(3010, "A9",  F_AINS_HI, 49),
    UA_UINT16_RO(3011, "A10", F_AINS_HI, 50),  UA_UINT16_RO(3012, "A11", F_AINS_HI, 51),
    UA_UINT16_RO(3013, "A12", F_AINS_HI, 52),  UA_UINT16_RO(3014, "A13", F_AINS_HI, 53),
    UA_UINT16_RO(3015, "A14", F_AINS_HI, 54),  UA_UINT16_RO(3016, "A15", F_AINS_HI, 55),

    // Digital & Interrupt Inputs (vidx 56..60)
    UA_BOOL_RO(4001, "I16", F_DINS, 56),  UA_BOOL_RO(4002, "I17", F_DINS, 57),
    UA_BOOL_RO(4003, "I18", F_DINS, 58),  UA_BOOL_RO(4004, "IN0", F_DINS, 59),
    UA_BOOL_RO(4005, "IN1", F_DINS, 60),
};

static void onOpcUaWrite(uint8_t vidx, uint32_t raw, void *) {
    if (vidx < 40u) {
        digitalWrite(ioPins[vidx], raw ? HIGH : LOW);
    }
}

void setup() {
    for (uint8_t i = 0;  i < 40; i++) { pinMode(ioPins[i], OUTPUT); digitalWrite(ioPins[i], LOW); }
    for (uint8_t i = 40; i < 61; i++) { pinMode(ioPins[i], INPUT); }

    Ethernet.begin(mac, ip);
    tcpServer.begin();

    opcua.begin(Ethernet.localIP());
    opcua.setIdentity("urn:controllino:mega:opcua", "ControllinoMega");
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
        for (uint8_t i = 40; i < 56; i++) opcua.setUInt16(i, (uint16_t)analogRead(ioPins[i]));
        for (uint8_t i = 56; i < 61; i++) opcua.setBool(i, digitalRead(ioPins[i]) != LOW);
    }
}