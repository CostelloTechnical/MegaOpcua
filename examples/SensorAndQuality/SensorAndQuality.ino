/*
 * SensorAndQuality — samples an analog sensor on A0 every 250 ms, sets
 * the subscription publish rate to 250 ms, and flags
 * UA_QUAL_BAD_SENSOR_FAILURE if the reading hits an open- or
 * short-circuit rail.
 *
 * Int16Value (ns=1;i=1002) carries the raw ADC counts and FloatValue
 * (ns=1;i=1005) the voltage; clients see the quality code change in
 * Read and via DataChangeNotifications.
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

const uint8_t  SENSOR_PIN     = A0;
const uint32_t SAMPLE_MS      = 250;
static uint32_t lastSampleMs  = 0;

void setup() {
    pinMode(4, OUTPUT);
    digitalWrite(4, HIGH);   // deselect SD card on Ethernet shield
    delay(500);              // allow W5100/W5500 power-on reset (UNO R4)
    Ethernet.init(10);       // explicit CS pin for UNO R4 Minima
    Ethernet.begin(mac, ip);
    tcpServer.begin();

    opcua.begin(Ethernet.localIP());
    opcua.setVariableStorage(varValues, varQuality);
    opcua.setPublishInterval(250);  // 4 Hz subscription updates
}

void loop() {
    opcua.poll(tcpServer);

    uint32_t now = millis();
    if (now - lastSampleMs >= SAMPLE_MS) {
        lastSampleMs = now;

        int16_t raw   = (int16_t)analogRead(SENSOR_PIN);
        float   volts = raw * (5.0f / 1023.0f);

        opcua.setInt16(1, raw);    // Int16Value (ns=1;i=1002)
        opcua.setFloat(4, volts);  // FloatValue (ns=1;i=1005)

        // Flag sensor fault if wired 4-20 mA / thermistor hits ADC rails
        ua_quality_t q = (raw <= 5 || raw >= 1018)
                             ? UA_QUAL_BAD_SENSOR_FAILURE
                             : UA_QUAL_GOOD;
        opcua.setQuality(1, q);
        opcua.setQuality(4, q);
    }
}
