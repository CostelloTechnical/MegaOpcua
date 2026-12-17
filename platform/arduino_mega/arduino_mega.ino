/*
 * arduino_mega.ino — minimal Mega 2560 server for the Stage 7 hardware
 * soak: DHCP first with a static fallback, default 5-variable address
 * space (BoolValue, Int16Value, Int32Value, UInt32Value, FloatValue).
 *
 * Connect with UaExpert to opc.tcp://<ip>:4840 and browse
 * Root -> Objects -> ArduinoMega.
 */
#include <SPI.h>
#include <Ethernet.h>
#include <MegaOpcua.h>

static byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED };
static IPAddress ip(192, 168, 1, 177);

static EthernetServer tcpServer(4840);
/* Built-in variable, quality and monitored-item storage (8 slots). */
static OpcUaServerSized<8> opcua;

void setup() {
    Serial.begin(115200);
    if (Ethernet.begin(mac) == 0) {
        Ethernet.begin(mac, ip);
    }
    tcpServer.begin();
    opcua.begin(Ethernet.localIP());
    Serial.print(F("OPC UA Server at "));
    Serial.print(Ethernet.localIP());
    Serial.println(F(":4840"));
}

void loop() {
    /* Poll first: lets the server observe a disconnect and reset its
     * channel/session state BEFORE the next client is accepted. */
    opcua.poll(tcpServer);
}