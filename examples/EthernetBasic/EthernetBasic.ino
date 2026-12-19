/*
 * EthernetBasic — minimal quickstart using the default 5-variable
 * address space (BoolValue, Int16Value, Int32Value, UInt32Value,
 * FloatValue).
 *
 * Connect with UaExpert to opc.tcp://<ip>:4840 and browse
 * Root -> Objects -> Device.
 */
#include <SPI.h>
#include <Ethernet.h>
#include <MicroOpcUa.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED };
IPAddress ip(192, 168, 0, 177);

EthernetServer tcpServer(4840);
// Live-variable storage (values + quality), indexed by vidx
static uint32_t varValues[8];
static uint8_t  varQuality[8];

OpcUaServer opcua;

void setup() {
    pinMode(4, OUTPUT);
    digitalWrite(4, HIGH);   // deselect SD card on Ethernet shield
    delay(500);              // allow W5100/W5500 power-on reset (UNO R4)
    Ethernet.init(10);       // explicit CS pin for UNO R4 Minima
    Ethernet.begin(mac, ip);
    tcpServer.begin();
    opcua.begin(Ethernet.localIP());
    opcua.setVariableStorage(varValues, varQuality);
}

void loop() {
    opcua.poll(tcpServer);
}
