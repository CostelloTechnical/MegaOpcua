/*
 * EthernetBasic — minimal quickstart using the default 5-variable
 * address space (BoolValue, Int16Value, Int32Value, UInt32Value,
 * FloatValue).
 *
 * Connect with UaExpert to opc.tcp://<ip>:4840 and browse
 * Root -> Objects -> ArduinoMega.
 */
#include <SPI.h>
#include <Ethernet.h>
#include <MegaOpcua.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED };
IPAddress ip(192, 168, 0, 177);

EthernetServer tcpServer(4840);
OpcUaServer opcua;

void setup() {
    Ethernet.begin(mac, ip);
    tcpServer.begin();
    opcua.begin(Ethernet.localIP());
}

void loop() {
    opcua.poll(tcpServer);
}
