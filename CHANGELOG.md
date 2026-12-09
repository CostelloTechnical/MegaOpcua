# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/)
and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- **Stalled client after deleting a subscription** — deleting the last
  active subscription no longer silently wipes the queued
  `PublishRequest`s: UaExpert keeps them in flight, and dropping them
  left the client stuck in `BadWaitingForInitialData` after the next
  subscription was created. The queue now survives (it is still cleared
  by `CloseSession` and disconnects) and `ua_sub_tick()` serves the
  pending requests from the new subscription immediately.

### Changed
- **`UA_READ_MAX_TARGETS` 48 -> 128** — UaExpert batches metadata
  (DataType, ValueRank, AccessLevel, ...) for whole dragged folders at
  ~9-10 attributes per variable, so 128 covers a 12-variable folder
  (~120 ReadValueIds) in one ReadRequest; beyond the cap the response
  stays well-formed (per-entry BadNodeIdUnknown). SRAM +240 B in the
  parser union (2.4 -> 2.7 KB static on the basic sketch).

### Added
- **Configurable monitored-item capacity** — `UA_MAX_MON_ITEMS` is now a
  build flag (`#ifndef`, default **34**, e.g. all Controllino MAXI I/O
  points at once); `UA_PROG_DEL_MI` uses it too, so a single
  `DeleteMonitoredItems` request removes every item.
- **Sketch-owned monitored-item storage** — `setMonitoredItemStorage(items)`
  (C++ template overload deduces the array length; NULL/0 restores the
  built-in 8-slot fallback `UA_DEFAULT_MON_ITEMS`). Every monitored-item
  loop bounds on the attached capacity.
- **Publish pagination with a TX-buffer budget** — `ua_put_publish_response()`
  packs monitored items up to a byte budget derived from
  `UA_TX_BUFFER_SIZE`, sets `MoreNotifications = true` when items remain,
  and only marks *emitted* items as sent; the remainder is delivered with
  the next queued `PublishRequest`. The budget accounts for the 4-byte
  StatusCode of non-Good-quality items (14-byte worst case, max 64 items
  per response on the default 1 KB TX buffer).

### Changed
- **Narrowed parser capture arrays** — `tgt.mi` entries use `uint16_t`
  NodeIds (0xFFFF sentinel) and `uint8_t` AttributeIds (0xFF sentinel),
  mirroring the Read view; `ua_parser_t` shrinks by ~166 B so every
  sketch no longer pays the full request-capture cost.
- Monitor and delete item loops, `ua_subs_clear()` and the session
  teardown all bound on `srv->mon_item_cap` (previously `sizeof`
  misuse on the storage pointer).

### Fixed
- Publish responses can no longer overflow the 1 KB TX buffer when many
  items change at once (previously the loop could return `false` after
  marking only the first items as sent, silently dropping the request).

## [1.1.1] — 2026-12-04

Metadata release: `library.properties` paragraph and sentence updated to
describe the subscription feature set; no functional changes.

## [1.1.0] — 2026-12-04

### Added
- **Inline node names** — `ua_node_t` carries `name` directly
  (`UA_NODE_NAME_MAX`, default 20, build-flag configurable). Custom
  address spaces no longer need a parallel `nodeNames[]` table; the
  `UA_NODE_OBJECT` / `UA_NODE_VAR_RO` / `UA_NODE_VAR_RW` macros take the
  name literal directly.
- **Dynamic variable storage** — `setVariableStorage(values, quality)`
  (C++ template overload deduces the array length) replaces the fixed
  8-variable arrays inside `ua_server_t`; zero-initializes and seeds
  defaults for the active address space.

### Changed
- `setAddressSpace(nodes, count)` — the `names` parameter was removed
  (breaking: switch custom tables to inline node names).
- Variable reads/writes fail safely with `BadAttributeIdInvalid` when
  storage is not attached or a `vidx` is out of range.
- All eight examples updated to the new API.

## [1.0.0] — 2026-11-30

Initial Arduino Library Manager release of the OPC UA server
(SecurityPolicy#None, anonymous) for the Mega 2560 + W5100/W5500:

- **Transport/framing** — HEL/ACK, ERR, CLO; streaming byte-by-byte
  parser (PROGMEM step program), no message buffering.
- **Secure channel & sessions** — OpenSecureChannel (Issue/Renew),
  CreateSession / ActivateSession / CloseSession, one session per
  channel.
- **Discovery** — FindServers, GetEndpoints, custom application identity
  (`setIdentity`), Server_NamespaceArray (i=2255) and built-in DataType
  nodes (i=1, 3, 4, 5, 6, 7, 10, 12) resolving natively.
- **Browse** — Organizes hierarchy, 8 targets per request.
- **Read / Write** — 12 attributes incl. Value/DataType/AccessLevel;
  per-variable read-only flags and quality codes (Good / Uncertain /
  Bad / SensorFailure) reported in Read and Publish; `onWrite` callback;
  Boolean, Byte, UInt16, Int16, Int32, UInt32, Float variables;
  runtime-configurable publishing interval (min 50 ms), idle/session
  timeout and keep-alive count; `lastError()` diagnostics; health
  getters (`isConnected`, `hasSession`, `activeSubscriptions`,
  `disconnect`).
- **Subscriptions** — CreateSubscription / ModifySubscription /
  CreateMonitoredItems / Publish (async DataChangeNotifications +
  keep-alives) / DeleteMonitoredItems / DeleteSubscriptions;
  2 subscriptions, 8 monitored items, 4-deep publish queue.
- **C++ wrapper** — `OpcUaServer`, `OpcUaTransport` (custom transports),
  Ethernet adapter, typed value accessors, `begin(IPAddress)` /
  `poll(EthernetServer)` conveniences.
- **Examples** — EthernetBasic, BasicServer, SensorAndQuality,
  WriteCallbackControl, CustomAddressSpace, IndustrialDiagnostics,
  EepromSetpoints, CustomTransport.
- Verified against opcua-asyncio with a 92-test host suite
  (AddressSanitizer-clean) and UaExpert hardware validation on a
  Mega 2560 + W5100 (~33 KB Flash / ~2.4 KB SRAM).
