/*
 * WriteCallbackControl — reacts immediately to client Write requests via
 * onWrite(): toggling a relay on BoolValue (idx 0) and updating a PWM
 * output on Int16Value (idx 1) without polling in loop().
 */
#include <SPI.h>
#include <Ethernet.h>
#include <MicroOpcUa.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED };
IPAddress ip(192, 168, 0, 177);

const uint8_t RELAY_PIN = LED_BUILTIN;
const uint8_t PWM_PIN   = 5;  // Hardware PWM pin on Mega 2560

EthernetServer tcpServer(4840);
// Live-variable storage (values + quality), indexed by vidx
static uint32_t varValues[8];
static uint8_t  varQuality[8];

OpcUaServer opcua;

static void handleClientWrite(uint8_t vidx, uint32_t raw, void * /*ctx*/) {
    if (vidx == 0) {
        // BoolValue (ns=1;i=1001) -> digital output
        digitalWrite(RELAY_PIN, raw != 0u ? HIGH : LOW);
    } else if (vidx == 1) {
        // Int16Value (ns=1;i=1002) -> clamped 0..255 PWM duty cycle
        int16_t duty = (int16_t)(uint16_t)raw;
        if (duty < 0)   duty = 0;
        if (duty > 255) duty = 255;
        analogWrite(PWM_PIN, (uint8_t)duty);
    }
}

void setup() {
    pinMode(RELAY_PIN, OUTPUT);
    pinMode(PWM_PIN, OUTPUT);
    digitalWrite(RELAY_PIN, LOW);
    analogWrite(PWM_PIN, 0);

    pinMode(4, OUTPUT);
    digitalWrite(4, HIGH);   // deselect SD card on Ethernet shield
    delay(500);              // allow W5100/W5500 power-on reset (UNO R4)
    Ethernet.init(10);       // explicit CS pin for UNO R4 Minima

    Ethernet.begin(mac, ip);
    tcpServer.begin();

    opcua.begin(Ethernet.localIP());
    opcua.setVariableStorage(varValues, varQuality);
    opcua.setBool(0, false);
    opcua.setInt16(1, 0);
    opcua.onWrite(handleClientWrite);
}

void loop() {
    opcua.poll(tcpServer);
}
