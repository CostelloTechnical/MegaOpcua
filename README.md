# MegaOpcua

An [OPC UA](https://opcfoundation.org/) server for the **Arduino Mega 2560**
(W5100/W5500 Ethernet shields), written to fit comfortably in the ATmega2560's
8 KB SRAM: **~2.3 KB Flash + ~2.3 KB SRAM**, no dynamic allocation, no
message buffering — every request is parsed byte-by-byte by a Flash-resident
(PROGMEM) step program.

```
Flash:  34,668 B (13% of 256 KB)     SRAM: 2,643 B (32% of 8 KB)
```

Protocol coverage (OPC UA Binary, SecurityPolicy#None):

| Service | Notes |
|---|---|
| HEL/ACK, ERR, CLO | TCP framing per OPC UA Part 6 |
| OpenSecureChannel | Issue + Renew, anonymous |
| FindServers / GetEndpoints | Discovery essentials |
| CreateSession / ActivateSession / CloseSession | One session per channel |
| Browse | Organizes hierarchy, no continuation points |
| Read | 12 attributes incl. Value, DataType, AccessLevel |
| Write | Value, with node-class and type checking |
| CreateSubscription / ModifySubscription / DeleteSubscriptions | Revised: 500 ms, lifetime 240, keep-alive 10; 2 subscriptions |
| CreateMonitoredItems / DeleteMonitoredItems | Value attribute, 8 items per session |
| Publish | Async DataChangeNotifications + keep-alives, 4-deep request queue |
| Server_NamespaceArray (i=2255) | `String[]` with the NS0 + application URIs |
| Built-in DataType nodes | i=1, 3, 4, 5, 6, 7, 10, 12 resolve natively (Byte/UInt16/String too) |

Library features (Stage 9): user-definable PROGMEM address space
(`setAddressSpace`), onWrite callback (`onWrite`), per-variable quality
(`setQuality`: Good / Uncertain / Bad / SensorFailure), per-variable
read-only flag, Byte + UInt16 variable types, custom identity
(`setIdentity`), and health getters (`isConnected`, `hasSession`,
`activeSubscriptions`, `disconnect`).

Verified against [opcua-asyncio](https://github.com/FreeOpcUa/opcua-asyncio)
with **63 host tests** (AddressSanitizer-clean), including wire-level
regression tests for malformed frames, null/empty arrays, `0x02` Numeric
NodeIds, and DataValue encoding variants.

## Requirements

- Arduino Mega 2560 (ATmega2560) with an Ethernet shield
  - W5100: stock `Ethernet` library (auto-installed)
  - W5500: [EthernetLarge](https://github.com/openthings/ArduinoCore-EthernetLarge)
    (swap the `#include <Ethernet.h>`)
- Other AVR boards will likely not fit in SRAM; the portable core compiles
  for any target (`opcua_platform.h` abstracts PROGMEM access).

## Installation

**Arduino IDE / Library Manager:** download this repository as a ZIP
(`Code → Download ZIP`), then *Sketch → Include Library → Add .ZIP Library*.

**Manual:** clone into your `Arduino/libraries/` folder.

**PlatformIO:** point to this repo in `lib_deps`.

## Quick start

```cpp
#include <SPI.h>
#include <Ethernet.h>
#include <MegaOpcua.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED };
IPAddress ip(192, 168, 1, 177);

EthernetServer tcpServer(4840);
EthernetClient activeClient;
OpcUaServer opcua;              // ~1.4 KB state: declare globally!
char endpointUrl[40];           // referenced by the server, keep alive

void setup() {
    Ethernet.begin(mac, ip);
    IPAddress local = Ethernet.localIP();
    snprintf(endpointUrl, sizeof(endpointUrl), "opc.tcp://%u.%u.%u.%u:4840",
             local[0], local[1], local[2], local[3]);
    tcpServer.begin();
    opcua.begin(endpointUrl);
}

void loop() {
    if (!activeClient || !activeClient.connected()) {
        EthernetClient incoming = tcpServer.available();
        if (incoming) activeClient = incoming;
    }
    opcua.poll(activeClient);

    // publish a live value (readable by clients on the next Read):
    // opcua.setFloat(4, analogRead(A0) / 1023.0f * 100.0f);
}
```

Seven ready-to-compile examples under `examples/`:

| Example | What it shows |
|---|---|
| **EthernetBasic** | Minimal quickstart: default address space, `begin(Ethernet.localIP())` + `poll(tcpServer)` |
| **BasicServer** | One writable variable of *every* supported type (Boolean, Byte, UInt16, Int16, Int32, UInt32, Float) in a custom address space, live-updating |
| **SensorAndQuality** | Analog sampling with `setPublishInterval(250)` and per-variable `UA_QUAL_BAD_SENSOR_FAILURE` on ADC rail values |
| **WriteCallbackControl** | `onWrite()` callback driving a relay and a PWM output directly from client writes |
| **CustomAddressSpace** | `UA_NODE_OBJECT` / `UA_NODE_VAR_RO` / `UA_NODE_VAR_RW` PROGMEM tables, custom identity, read-only sensors + writable outputs |
| **IndustrialDiagnostics** | AVR watchdog, status LEDs, `lastError()` logging, configurable timeouts/keep-alives, E-stop disconnect |
| **EepromSetpoints** | Setpoint persistence in EEPROM with a dirty flag (survives power cycles) |
| **CustomTransport** | `OpcUaTransport` subclass for any Arduino `Client` stream (WiFiClient, etc.) |

Connect with UaExpert (or any OPC UA client) to `opc.tcp://<board-ip>:4840`
and browse `Root → Objects → ArduinoMega`.

## API

### `OpcUaServer`

| Method | Description |
|---|---|
| `void begin(const char *endpointUrl)` | Initialise server; the URL string is referenced, not copied — keep it in static storage |
| `void poll(EthernetClient &client)` | One poll cycle (framing, services, TX flush) |
| `void poll(OpcUaTransport &transport)` | Poll against a custom transport |

### Live value table (index → node)

| Index | Node | Type | Default |
|---|---|---|---|
| 0 | `BoolValue` (ns=1;i=1001) | Boolean | `true` |
| 1 | `Int16Value` (ns=1;i=1002) | Int16 | `-42` |
| 2 | `Int32Value` (ns=1;i=1003) | Int32 | `123456` |
| 3 | `UInt32Value` (ns=1;i=1004) | UInt32 | `4000000000` |
| 4 | `FloatValue` (ns=1;i=1005) | Float | `3.14f` |

Typed accessors: `getBool/setBool`, `getInt16/setInt16`, `getInt32/setInt32`,
`getUInt32/setUInt32`, `getFloat/setFloat`, plus `rawValue/setRawValue` for
the 32-bit storage word. Client writes land in the same table; values
persist until power-cycle (SRAM).

### Custom transports

Implement the six virtuals of `OpcUaTransport` (available/read/write/
connected/close/millisNow) and pass the object to `poll()` — e.g. for
EthernetLarge, W5500, or any other TCP stack.

### Compile-time configuration

Buffer sizes can be overridden with build flags:

```
-DUA_RX_SCRATCH_SIZE=512 -DUA_TX_BUFFER_SIZE=2048
```

Each `ua_server_t` adds ~1.3 KB of SRAM per instance; the shipped sizing
matches the W5100's 2 KB socket buffers.

## Address space

```
Root (ns=0;i=84) ─Organizes→ Objects (ns=0;i=85)
                            └─Organizes→ ArduinoMega (ns=1;i=1000)
                                          ├─ BoolValue   (ns=1;i=1001)
                                          ├─ Int16Value  (ns=1;i=1002)
                                          ├─ Int32Value  (ns=1;i=1003)
                                          ├─ UInt32Value (ns=1;i=1004)
                                          └─ FloatValue  (ns=1;i=1005)
```

All node metadata (names, class, types, hierarchy) is Flash-resident
(PROGMEM); only live values occupy SRAM.

## Limitations

- SecurityPolicy#None (plaintext) and anonymous identity only — expose the
  device on a trusted network.
- One client / one session per `EthernetServer` instance.
- Max 8 targets per Browse/Read/Write request; scalar variables only
  (Boolean, Int16, Int32, UInt32, Float); no timestamps in Read results.
- No Subscribe/MonitoredItems, no method calls, no historical access.
- Values reset to defaults on power cycle.

## How it fits in 8 KB

The core never buffers a full request or response message:

- **Requests** are consumed byte-by-byte by a PROGMEM *step program*
  (`ua_parser_t`): each step validates/captures one field; ~120 B of parser
  state total, shared in a union across service types.
- **Responses** are assembled into a 1 KB TX buffer and flushed
  incrementally; the message size field is back-patched after assembly.
- Node metadata and all strings live in Flash via `PROGMEM` with
  `pgm_read_*` accessors (host builds dereference normally).

## Testing

The library core is exercised by a 63-test suite (pytest + opcua-asyncio +
raw-socket wire tests) running the same source on the host with
AddressSanitizer and `-Wall -Wextra -Werror`:

- Stage 0–5: framing, secure channel, discovery, sessions, browse
- Stage 6: Read/Write incl. type mismatches, invalid attributes, error
  DataValues, reconnect persistence
- Soak harness (`tests/soak_stage7.py`): repeated connect/browse/read/
  write/close cycles plus malformed-frame probes

## License

MIT — see [LICENSE](LICENSE).
