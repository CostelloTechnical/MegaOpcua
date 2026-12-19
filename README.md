# MicroOpcUa

A zero-heap, streaming [OPC UA](https://opcfoundation.org/) server for
microcontrollers with **4+ KB SRAM** — Arduino Mega 2560, Arduino UNO R4,
Controllino, ESP32, RP2040 and STM32 targets. On the reference ATmega2560
build it fits comfortably in 8 KB SRAM: **~35 KB Flash + ~2.7 KB SRAM** for
the basic sketch, no dynamic allocation, no message buffering — every request
is parsed byte-by-byte by a Flash-resident (PROGMEM) step program.

```
Flash:  34,924 B (13% of 256 KB)     SRAM: 2,736 B (33% of 8 KB)
        (EthernetBasic example sketch, Arduino Mega 2560)
```

Protocol coverage (OPC UA Binary, SecurityPolicy#None):

| Service | Notes |
|---|---|
| HEL/ACK, ERR, CLO | TCP framing per OPC UA Part 6 |
| OpenSecureChannel | Issue + Renew, anonymous |
| FindServers / GetEndpoints | Discovery essentials, custom identity |
| CreateSession / ActivateSession / CloseSession | One session per channel; optional username/password identity |
| Browse | Organizes hierarchy, no continuation points |
| Read | 12 attributes incl. Value, DataType, AccessLevel, per-variable quality |
| Write | Value, with node-class, read-only and type checking; onWrite callback |
| CreateSubscription / ModifySubscription / DeleteSubscriptions | 2 subscriptions; runtime-configurable interval (default 500 ms) and keep-alive count |
| CreateMonitoredItems / DeleteMonitoredItems | Value attribute, 34 items per session (default, build-flag configurable) |
| Publish | Async DataChangeNotifications + keep-alives, 4-deep request queue |
| Server_NamespaceArray (i=2255) | `String[]` with the NS0 + application URIs |
| Built-in DataType nodes | i=1, 3, 4, 5, 6, 7, 10, 12 resolve natively (Byte/UInt16/String too) |

Library features:

- **User-definable PROGMEM address space** (`setAddressSpace`) with the
  `UA_NODE_OBJECT` / `UA_NODE_VAR_RO` / `UA_NODE_VAR_RW` macros — node
  names are inline in the table (no parallel name arrays); NS0 metadata
  is appended automatically. Per-variable read-only flags.
- **Dynamic variable storage** (`setVariableStorage`) — sketch-owned
  arrays of any size (3 variables or 50), values + quality codes.
- **Configurable monitored-item storage** (`setMonitoredItemStorage`) —
  sketch-owned item table of any size (e.g. 34 for a Controllino MAXI
  of I/O); the built-in fallback holds 8.
- **Optional username/password authentication** (`setCredentials`) —
  UaExpert/Kepware clients switch from Anonymous to Username; NULL
  credentials keep anonymous-only mode (default, 5 bytes of state).
  Once credentials are configured, Browse/Read/Write and the
  subscription services require a successful `ActivateSession`:
  `CreateSession` alone returns `BadSessionNotActivated` (0x80270000).
- **onWrite callback** — react to client writes immediately (relays, PWM).
- **Per-variable quality** (`setQuality`: Good / Uncertain / Bad /
  SensorFailure) — reported in Read and in Publish notifications.
- **Runtime-configurable** publishing interval (min 50 ms), idle/session
  timeout (min 10 s) and keep-alive count — all negotiated with clients.
- **Byte + UInt16 variable types**, custom application identity
  (`setIdentity`), health getters (`isConnected`, `hasSession`,
  `activeSubscriptions`, `disconnect`), and `lastError()` diagnostics.

Verified against [opcua-asyncio](https://github.com/FreeOpcUa/opcua-asyncio)
with a **116-test host suite** (AddressSanitizer-clean), including
wire-level regression tests for malformed frames, null/empty arrays,
`0x02` Numeric NodeIds, DataValue encoding variants and subscription
notification payloads — plus UaExpert hardware validation on a Mega 2560
+ W5100.

## Requirements

- Any microcontroller with 4+ KB SRAM. The portable core (`opcua_platform.h`)
  abstracts PROGMEM access, so the same source builds for AVR boards (Arduino
  Mega, Controllino) and non-AVR targets (UNO R4, ESP32, RP2040, STM32),
  where `UA_PROGMEM` resolves to plain Flash/ROM.
- Ethernet: W5100/W5500 shields with the stock `Ethernet` library, or any
  TCP stream via a custom `OpcUaTransport` (see the CustomTransport example).
  Wi-Fi and other Arduino `Client` streams work out of the box through
  `OpcUaClientTransport` / `poll(Client &)` — no subclassing required.
  - W5500 on Arduino Mega: [EthernetLarge](https://github.com/openthings/ArduinoCore-EthernetLarge)
    (swap the `#include <Ethernet.h>`).
- On an **Arduino UNO R4 Minima** with a shield on pin 10, drive pin 4 high
  before `Ethernet.begin(...)`:
  `pinMode(4, OUTPUT); digitalWrite(4, HIGH); delay(500); Ethernet.init(10);`
  (the generic examples already include these lines).

## Installation

**Arduino IDE / Library Manager:** download this repository as a ZIP
(`Code → Download ZIP`), then *Sketch → Include Library → Add .ZIP Library*.

**Manual:** clone into your `Arduino/libraries/` folder.

**PlatformIO:** point to this repo in `lib_deps`.

## Quick start

```cpp
#include <SPI.h>
#include <Ethernet.h>
#include <MicroOpcUa.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED };
IPAddress ip(192, 168, 0, 177);

// Live-variable storage (values + quality), indexed by vidx
static uint32_t varValues[8];
static uint8_t  varQuality[8];

EthernetServer tcpServer(4840);
OpcUaServer opcua;              // ~2.45 KB state: declare globally!

void setup() {
    Ethernet.begin(mac, ip);
    tcpServer.begin();
    opcua.begin(Ethernet.localIP());   // formats "opc.tcp://<ip>:4840"
    opcua.setVariableStorage(varValues, varQuality);
}

void loop() {
    opcua.poll(tcpServer);   // accepts clients, resets state on disconnect

    // publish a live value (readable by clients on the next Read):
    // opcua.setFloat(4, analogRead(A0) / 1023.0f * 100.0f);
}
```

Eleven ready-to-compile examples under `examples/`:

| Example | What it shows |
|---|---|
| **EthernetBasic** | Minimal quickstart: default address space, `begin(Ethernet.localIP())` + `poll(tcpServer)` |
| **BasicServer** | One writable variable of *every* supported type (Boolean, Byte, UInt16, Int16, Int32, UInt32, Float) in a custom address space, live-updating |
| **SensorAndQuality** | Analog sampling with `setPublishInterval(250)` and per-variable `UA_QUAL_BAD_SENSOR_FAILURE` on ADC rail values |
| **WriteCallbackControl** | `onWrite()` callback driving a relay and a PWM output directly from client writes |
| **CustomAddressSpace** | `UA_NODE_OBJECT` / `UA_NODE_VAR_RO` / `UA_NODE_VAR_RW` PROGMEM tables, custom identity, read-only sensors + writable outputs |
| **IndustrialDiagnostics** | AVR watchdog, status LEDs, `lastError()` logging, configurable timeouts/keep-alives, E-stop disconnect, 34-item monitored-item storage |
| **EepromSetpoints** | Setpoint persistence in EEPROM with a dirty flag (survives power cycles) |
| **CustomTransport** | `OpcUaTransport` subclass for any Arduino `Client` stream (WiFiClient, etc.) |
| **ControllinoMaxi** | Controllino MAXI (34 I/O points): `OpcUaServerSized<34>`, NS1 shorthand macros, foldered address space, `setCredentials()`, write-driven outputs |
| **ControllinoMega** | Controllino MEGA (61 I/O points): 7 folders of ≤12 variables each, same API pattern |
| **ControllinoStateMachine** | Start/Stop commands drive a stepper state machine over all 34 MAXI I/O points: outputs on one per second (R0→R9, D0→D11), off in reverse at 500 ms each |

Connect with UaExpert (or any OPC UA client) to `opc.tcp://<board-ip>:4840`
and browse `Root → Objects → Device`.

## API

### `OpcUaServer`

| Method | Description |
|---|---|
| `void begin(const char *endpointUrl)` | Initialise server; the URL string is referenced, not copied — keep it in static storage |
| `void begin(IPAddress ip, uint16_t port = 4840)` | Formats and stores `opc.tcp://<ip>:<port>` internally |
| `void setVariableStorage(values, quality)` | Attach the live-variable arrays (auto-sized via the template overload); zero-initializes and seeds defaults |
| `void setAddressSpace(const ua_node_t *nodes, uint8_t count)` | Replace the address space with a custom PROGMEM table (names are inline in each node) |
| `void poll(EthernetServer &server)` | Full single-client lifecycle: polls the active client, resets state on disconnect, accepts the next one |
| `void poll(Client &client)` | One poll cycle (framing, services, TX flush); works with `EthernetClient`, `WiFiClient`, or any Arduino `Client` via `OpcUaClientTransport` |
| `void poll(OpcUaTransport &transport)` | Poll against a custom transport |

### `OpcUaServerSized<NVars, NMon = NVars>`

Self-contained subclass with built-in variable/quality tables and
monitored-item storage sized at compile time — no boilerplate arrays, no
`set*Storage()` calls (e.g. `OpcUaServerSized<34>` for a Controllino MAXI of
I/O). Declare globally, never on the stack.

### Runtime configuration

| Method | Description |
|---|---|
| `void setPublishInterval(uint32_t ms)` | Publishing/sampling interval (min 50 ms, default 500 ms) — negotiated with clients |
| `void setIdleTimeout(uint32_t ms)` | Idle/session timeout (min 10 s, default 120 s) |
| `void setKeepAliveCount(uint16_t n)` | Subscription keep-alive count (min 1, default 10) |
| `void setCredentials(const char *username, const char *password)` | Require username/password on ActivateSession; the strings are referenced, not copied (NULL = anonymous only, the default). The endpoint then advertises the `username` UserTokenPolicy |
| `void setIdentity(const char *uri, const char *name)` | Custom ApplicationUri / ApplicationName (RAM strings) |
| `void onWrite(cb, ctx)` | Callback fired immediately after a valid client write |
| `void setQuality(idx, q)` | Per-variable quality: `UA_QUAL_GOOD`, `UA_QUAL_UNCERTAIN`, `UA_QUAL_BAD`, `UA_QUAL_BAD_SENSOR_FAILURE` |
| `void setMonitoredItemStorage(items)` | Attach sketch-owned monitored-item storage (auto-sized template overload); NULL/0 restores the built-in 8-slot fallback |
| `bool isConnected()` / `bool hasSession()` | Connection / session state |
| `uint8_t activeSubscriptions()` | Number of active subscriptions |
| `void disconnect()` | Drop the active client (e.g. E-stop) |
| `uint32_t lastError()` / `void clearLastError()` | StatusCode of the last ERR frame or ServiceFault |

### Live value table (index → node)

| Index | Node | Type | Default |
|---|---|---|---|
| 0 | `BoolValue` (ns=1;i=1001) | Boolean | `true` |
| 1 | `Int16Value` (ns=1;i=1002) | Int16 | `-42` |
| 2 | `Int32Value` (ns=1;i=1003) | Int32 | `123456` |
| 3 | `UInt32Value` (ns=1;i=1004) | UInt32 | `4000000000` |
| 4 | `FloatValue` (ns=1;i=1005) | Float | `3.14f` |

Typed accessors: `getBool/setBool`, `getByte/setByte`, `getUInt16/setUInt16`,
`getInt16/setInt16`, `getInt32/setInt32`, `getUInt32/setUInt32`,
`getFloat/setFloat`, plus `rawValue/setRawValue` for the 32-bit storage
word. Client writes land in the same table; values persist until
power-cycle (SRAM).

### Custom transports

Implement the six virtuals of `OpcUaTransport` (available/read/write/
connected/close/millisNow) and pass the object to `poll()` — e.g. for
EthernetLarge, W5500, or any other TCP stack. For Wi-Fi and other Arduino
`Client` streams, `OpcUaClientTransport` / `poll(Client &)` works out of
the box without subclassing `OpcUaTransport`.

### Compile-time configuration

Buffer sizes can be overridden with build flags:

```
-DUA_RX_SCRATCH_SIZE=512 -DUA_TX_BUFFER_SIZE=2048
```

Other `#ifndef`-overridable sizing flags: `UA_BROWSE_MAX_TARGETS`,
`UA_READ_MAX_TARGETS`, `UA_MAX_SUBSCRIPTIONS`, `UA_MAX_MON_ITEMS`,
`UA_PUB_QUEUE_SIZE`, `UA_NODE_NAME_MAX`.

Each `ua_server_t` adds ~2.45 KB of SRAM per instance; the shipped sizing
matches the W5100's 2 KB socket buffers.

## Address space

```
Root (ns=0;i=84) ─Organizes→ Objects (ns=0;i=85)
                             └─Organizes→ Device (ns=1;i=1000)
                                           ├─ BoolValue   (ns=1;i=1001)
                                           ├─ Int16Value  (ns=1;i=1002)
                                           ├─ Int32Value  (ns=1;i=1003)
                                           ├─ UInt32Value (ns=1;i=1004)
                                           └─ FloatValue  (ns=1;i=1005)
```

All node metadata (names, class, types, hierarchy) is Flash-resident
(PROGMEM); only live values occupy SRAM. The NS0 metadata nodes
(Organizes, ServerStatus.State, NamespaceArray, built-in DataTypes) are
provided by the library and never appear in custom address spaces.

**Implicit tree roots:** custom tables may omit the boilerplate `Root`
(ns=0;i=84) and `Objects` (ns=0;i=85) rows — use the `UA_ROOT` and
`UA_OBJECTS` parent sentinels instead (see the NS1 shorthand macros in
`opcua_server.h`). The library appends these two nodes automatically.
Note: `UA_OBJECTS` resolves to the implicit meta-table Objects folder;
if your table *explicitly* defines an `(0, 85)` Objects row, children
parented with `UA_OBJECTS` will not attach to it — mix only one style.

## Limitations

- SecurityPolicy#None (plaintext). Identity is anonymous by default or
  username/password when `setCredentials()` is called; because the policy
  is None the token travels **unencrypted** — this is access control, not
  transport security. Expose the device on a trusted network.
- One client / one session per `EthernetServer` instance.
- Max 8 targets per Browse/Write request and 128 per Read request; scalar
  variables only (Boolean, Byte, UInt16, Int16, Int32, UInt32, Float);
  no timestamps in Read results.
- Monitored items only on the Value attribute; no Events, no method
  calls, no historical access, no retransmission queue.
- Monitored-item capacity defaults to 34 (one Controllino MAXI of I/O);
  raise/lower with `-DUA_MAX_MON_ITEMS=n`, and attach a bigger
  sketch-owned item table with `setMonitoredItemStorage()`.
- Values reset to defaults on power cycle (see the EepromSetpoints
  example for persistence).

## How it fits in 8 KB

The core never buffers a full request or response message:

- **Requests** are consumed byte-by-byte by a PROGMEM *step program*
  (`ua_parser_t`): each step validates/captures one field; ~600 B of
  parser state total, shared in a union across service types.
- **Responses** are assembled into a 1 KB TX buffer and flushed
  incrementally; the message size field is back-patched after assembly.
- Node metadata and all strings live in Flash via `PROGMEM` with
  `pgm_read_*` accessors (host builds dereference normally).

## License

MIT — see [LICENSE](LICENSE).
