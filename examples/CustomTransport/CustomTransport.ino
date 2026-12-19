/*
 * CustomTransport — shows how to subclass OpcUaTransport to run the C99
 * core over any Arduino Client-compatible stream (e.g., WiFiClient,
 * EthernetClient, or a custom TCP wrapper) without relying on the
 * built-in Ethernet adapter.
 */
#include <SPI.h>
#include <Ethernet.h>
#include <MicroOpcUa.h>

// Generic adapter for any Arduino Client (WiFiClient, UIPClient, etc.)
class GenericClientTransport : public OpcUaTransport {
public:
    explicit GenericClientTransport(Client &client) : _c(client) {}

    int available() override { return _c.available(); }
    int read(uint8_t *buf, size_t len) override { return _c.read(buf, len); }
    int write(const uint8_t *buf, size_t len) override {
        return (int)_c.write(buf, len);
    }
    bool connected() override { return _c.connected(); }
    void close() override { _c.stop(); }

private:
    Client &_c;
};

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0x07 };
IPAddress ip(192, 168, 0, 177);

EthernetServer tcpServer(4840);
EthernetClient activeClient;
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

    // Literal endpoint URL stays alive for the lifetime of the sketch
    opcua.begin("opc.tcp://192.168.0.177:4840");
    opcua.setVariableStorage(varValues, varQuality);
}

void loop() {
    GenericClientTransport transport(activeClient);
    opcua.poll(transport);

    if (!activeClient || !activeClient.connected()) {
        EthernetClient incoming = tcpServer.available();
        if (incoming) {
            activeClient = incoming;
        }
    }
}
