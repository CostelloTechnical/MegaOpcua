/*
 * MicroOpcUa.h — Arduino C++ wrapper for the MicroOpcUa OPC UA server core.
 *
 * The core (opcua_server.c) is plain C99 and platform-agnostic: it streams
 * through a transport vtable (ua_transport_t) and never buffers a whole
 * message. This header adds:
 *
 *   - OpcUaTransport:       C++ transport interface for custom transports
 *   - OpcUaClientTransport: generic adapter for any Arduino Client
 *   - OpcUaEthernetTransport: adapter for the Arduino Ethernet library
 *                             (W5100 shields; W5500 via EthernetLarge)
 *   - OpcUaServer:          the server object (poll-driven, one client)
 *   - OpcUaServerSized:     server with built-in variable & monitored-item storage
 *
 * Services served: HEL/ACK/ERR/CLO framing, OpenSecureChannel,
 * FindServers, GetEndpoints, CreateSession, ActivateSession,
 * CloseSession, Browse, Read, Write, and — since Stage 8 —
 * CreateSubscription, ModifySubscription, CreateMonitoredItems, Publish
 * (DataChangeNotifications + keep-alives), DeleteMonitoredItems and
 * DeleteSubscriptions.
 *
 * Footprint: sizeof(OpcUaServer) is ~2.45 KB of static state (TX buffer
 * 1024 B + RX scratch 256 B + parser union, dominated by the 128-entry
 * Read-target view, + subscription tables + live values). Declare it
 * globally — never on the stack.
 */
#ifndef MICRO_OPCUA_H
#define MICRO_OPCUA_H

#include <Arduino.h>
#if defined(__has_include)
#if __has_include(<Client.h>)
#include <Client.h>
#elif __has_include(<api/Client.h>)
#include <api/Client.h>
#endif
#if __has_include(<IPAddress.h>)
#include <IPAddress.h>
#elif __has_include(<api/IPAddress.h>)
#include <api/IPAddress.h>
#endif
#else
#include <Client.h>
#include <IPAddress.h>
#endif
#include <stdio.h>
#include <string.h>

extern "C" {
#include "opcua_server.h"
}

#if defined(__has_include)
#if __has_include(<Ethernet.h>)
#define MICRO_OPCUA_HAS_ETHERNET 1
#include <Ethernet.h>
#endif
#endif

/*
 * Custom transport interface. Implement these six methods and pass the
 * object to OpcUaServer::poll().
 */
class OpcUaTransport {
public:
    virtual ~OpcUaTransport() {}
    /* Bytes currently available to read (>= 0). */
    virtual int available() = 0;
    /* Reads up to len bytes; returns bytes read (>= 0) or -1 on error. */
    virtual int read(uint8_t *buf, size_t len) = 0;
    /* Writes len bytes; returns bytes written (>= 0) or -1 on error. */
    virtual int write(const uint8_t *buf, size_t len) = 0;
    /* True while the TCP connection is active. */
    virtual bool connected() = 0;
    /* Closes the TCP connection. */
    virtual void close() = 0;
    /* Monotonic millisecond clock (defaults to millis()). */
    virtual uint32_t millisNow() { return millis(); }

    OpcUaTransport() { bind(); }

    /* vtable view consumed by the C core (binds the static thunks on
     * first use) */
    ua_transport_t &raw() {
        if (_t.ctx != this) {
            bind();
        }
        return _t;
    }

private:
    /* Zero-initialised: raw() tests _t.ctx before binding, and the lazy
     * check must never read indeterminate stack memory. */
    ua_transport_t _t = {};
    void bind();
};

/* Generic adapter: any Arduino Client (EthernetClient, WiFiClient, ...)
 * works out of the box. */
class OpcUaClientTransport : public OpcUaTransport {
public:
    explicit OpcUaClientTransport(Client &client) : _client(client) {}
    int available() override { return _client.available(); }
    int read(uint8_t *buf, size_t len) override {
        return _client.read(buf, len);
    }
    int write(const uint8_t *buf, size_t len) override {
        return (int)_client.write(buf, len);
    }
    bool connected() override {
        return (bool)_client && _client.connected();
    }
    void close() override { _client.stop(); }

private:
    Client &_client;
};

#ifdef MICRO_OPCUA_HAS_ETHERNET
/* Adapter for EthernetClient (stock Ethernet library, W5100; W5500 works
 * with EthernetLarge's compatible EthernetClient). */
class OpcUaEthernetTransport : public OpcUaClientTransport {
public:
    explicit OpcUaEthernetTransport(EthernetClient &client)
        : OpcUaClientTransport(client) {}
};
#endif /* MICRO_OPCUA_HAS_ETHERNET */

/*
 * The OPC UA server.
 *
 * Single client, SecurityPolicy#None, anonymous or username/password
 * sessions. Call poll() from loop() as often as possible. Services served:
 *   GetEndpoints, FindServers, CreateSession, ActivateSession,
 *   CloseSession, Browse, Read, Write, CreateSubscription,
 *   ModifySubscription, CreateMonitoredItems, Publish,
 *   DeleteMonitoredItems, DeleteSubscriptions.
 */
class OpcUaServer {
public:
    /* Initialise the server. Configuration calls made before begin()
     * (setCredentials, setIdentity, setAddressSpace, ...) survive. */
    OpcUaServer() {
        ua_server_init(&_srv);
    }

    /* Bind the endpoint URL string. The string is referenced, not copied —
     * keep it alive (global buffer or literal with static storage). */
    void begin(const char *endpointUrl) {
        ua_server_set_endpoint(&_srv, endpointUrl);
    }

    /* Drive one poll cycle against a custom transport. */
    void poll(OpcUaTransport &transport) {
        ua_server_poll(&_srv, &transport.raw());
    }

    /* Convenience: format and store "opc.tcp://<ip>:<port>" internally. */
    void begin(IPAddress ip, uint16_t port = 4840u) {
        snprintf(_endpointBuf, sizeof(_endpointBuf),
                 "opc.tcp://%u.%u.%u.%u:%u",
                 ip[0], ip[1], ip[2], ip[3], (unsigned)port);
        begin(_endpointBuf);
    }

    /* Convenience: drive one poll cycle against any Arduino Client. */
    void poll(Client &client) {
        OpcUaClientTransport transport(client);
        ua_server_poll(&_srv, &transport.raw());
    }

#ifdef MICRO_OPCUA_HAS_ETHERNET
    /* Convenience: manage the single-client lifecycle against an
     * EthernetServer (always polls the active client before accepting a
     * new one so session state is cleanly reset on disconnect). */
    void poll(EthernetServer &server) {
        poll(_client);
        if (!_client || !_client.connected()) {
            EthernetClient incoming = server.available();
            if (incoming) {
                _client = incoming;
            }
        }
    }
#endif

    /* ---- Live value table (raw 32-bit words) ------------------------ *
     * Index map of the shipped address space (see README):
     *   0 BoolValue, 1 Int16Value, 2 Int32Value, 3 UInt32Value,
     *   4 FloatValue. Storage is supplied by the sketch via
     *   setVariableStorage(). Values persist until reset (SRAM).    */

    uint32_t rawValue(uint8_t idx) const {
        return (_srv.var_values != 0 && idx < _srv.var_count)
            ? _srv.var_values[idx] : 0u;
    }
    void setRawValue(uint8_t idx, uint32_t raw) {
        if (_srv.var_values != 0 && idx < _srv.var_count) {
            _srv.var_values[idx] = raw;
        }
    }

    bool getBool(uint8_t idx) const { return rawValue(idx) != 0u; }
    void setBool(uint8_t idx, bool v) { setRawValue(idx, v ? 1u : 0u); }

    int16_t getInt16(uint8_t idx) const {
        return (int16_t)(uint16_t)rawValue(idx);
    }
    void setInt16(uint8_t idx, int16_t v) {
        setRawValue(idx, (uint32_t)(uint16_t)v);
    }

    int32_t getInt32(uint8_t idx) const { return (int32_t)rawValue(idx); }
    void setInt32(uint8_t idx, int32_t v) {
        setRawValue(idx, (uint32_t)v);
    }

    uint32_t getUInt32(uint8_t idx) const { return rawValue(idx); }
    void setUInt32(uint8_t idx, uint32_t v) { setRawValue(idx, v); }

    float getFloat(uint8_t idx) const {
        float f = 0.0f;
        const uint32_t raw = rawValue(idx);
        memcpy(&f, &raw, sizeof(f));
        return f;
    }
    void setFloat(uint8_t idx, float f) {
        uint32_t raw = 0u;
        memcpy(&raw, &f, sizeof(raw));
        setRawValue(idx, raw);
    }

    /* Byte & UInt16 accessors (Stage 9) */
    uint8_t getByte(uint8_t idx) const { return (uint8_t)rawValue(idx); }
    void setByte(uint8_t idx, uint8_t v) { setRawValue(idx, v); }
    uint16_t getUInt16(uint8_t idx) const { return (uint16_t)rawValue(idx); }
    void setUInt16(uint8_t idx, uint16_t v) { setRawValue(idx, v); }

    /* ---- Stage 9: identity, custom address space, callbacks, health -- */

    /* Custom application identity; NULL = built-in PROGMEM defaults. */
    void setIdentity(const char *appUri, const char *appName) {
        ua_server_set_identity(&_srv, appUri, appName);
    }

    /* Replace the address space with a user PROGMEM table (NS0 metadata
     * nodes are provided by the library automatically). */
    void setAddressSpace(const ua_node_t *nodes, uint8_t count) {
        ua_server_set_address_space(&_srv, nodes, count);
    }

    /* Convenience overload: the array length is deduced automatically. */
    template <size_t N>
    void setAddressSpace(const ua_node_t (&nodes)[N]) {
        static_assert(N <= UA_MAX_NODES, "Address space exceeds max node count");
        ua_server_set_address_space(&_srv, nodes, (uint8_t)N);
    }

    /* Attach sketch-owned live-variable storage (values + quality,
     * indexed by vidx). Zero-initializes both and seeds defaults. */
    void setVariableStorage(uint32_t *values, uint8_t *quality,
                            uint8_t count) {
        ua_server_set_variable_storage(&_srv, values, quality, count);
    }

    /* Convenience overload: the array length is deduced automatically. */
    template <size_t N>
    void setVariableStorage(uint32_t (&values)[N], uint8_t (&quality)[N]) {
        static_assert(N <= 255u, "Variable storage exceeds uint8_t count");
        setVariableStorage(values, quality, (uint8_t)N);
    }

    /* Attach sketch-owned monitored-item storage; NULL/0 restores the
     * built-in 8-slot fallback. */
    void setMonitoredItemStorage(ua_mon_item_t *items, uint8_t capacity) {
        ua_server_set_monitored_item_storage(&_srv, items, capacity);
    }

    /* Convenience overload: the array length is deduced automatically. */
    template <size_t N>
    void setMonitoredItemStorage(ua_mon_item_t (&items)[N]) {
        static_assert(N <= 255u, "Monitored item storage exceeds uint8_t capacity");
        ua_server_set_monitored_item_storage(&_srv, items, (uint8_t)N);
    }

    /* Require username/password on ActivateSession; NULL = anonymous only. */
    void setCredentials(const char *username, const char *password) {
        ua_server_set_credentials(&_srv, username, password);
    }

    /* Callback fired immediately after a valid client Write. */
    void onWrite(ua_write_cb_t cb, void *ctx = 0) {
        ua_server_set_write_cb(&_srv, cb, ctx);
    }

    /* Per-variable DataValue quality. */
    void setQuality(uint8_t idx, ua_quality_t q) {
        ua_server_set_quality(&_srv, idx, (uint8_t)q);
    }

    /* Connection & health introspection. */
    bool isConnected() const { return ua_server_is_connected(&_srv); }
    bool hasSession() const { return ua_server_has_session(&_srv); }
    uint8_t activeSubscriptions() const {
        return ua_server_active_subs(&_srv);
    }
    void disconnect() { ua_server_disconnect(&_srv); }

    /* Subscription publishing/sampling interval in ms
     * (min 50 ms, default 500 ms) — Stage 9.1. */
    void setPublishInterval(uint32_t ms) {
        ua_server_set_publish_interval(&_srv, ms);
    }
    uint32_t publishInterval() const {
        return ua_server_get_publish_interval(&_srv);
    }

    /* Idle & session timeout in ms (min 10000 ms, default 120000 ms). */
    void setIdleTimeout(uint32_t ms) {
        ua_server_set_idle_timeout(&_srv, ms);
    }
    uint32_t idleTimeout() const {
        return ua_server_get_idle_timeout(&_srv);
    }

    /* Subscription keep-alive count (min 1, default 10). */
    void setKeepAliveCount(uint16_t count) {
        ua_server_set_keep_alive_count(&_srv, count);
    }
    uint16_t keepAliveCount() const {
        return ua_server_get_keep_alive_count(&_srv);
    }

    /* Last ERR / ServiceFault StatusCode (0 = none). */
    uint32_t lastError() const { return ua_server_last_error(&_srv); }
    void clearLastError() { ua_server_clear_last_error(&_srv); }

private:
    ua_server_t _srv;
    char _endpointBuf[40];
#ifdef MICRO_OPCUA_HAS_ETHERNET
    EthernetClient _client;
#endif
};

/*
 * Self-contained server with built-in variable & monitored-item storage.
 * Eliminates the three boilerplate arrays and two set*Storage() calls.
 * Declare globally — never on the stack.
 */
template <uint8_t NVars, uint8_t NMon = NVars>
class OpcUaServerSized : public OpcUaServer {
public:
    static_assert(NVars > 0u, "NVars must be at least 1");
    static_assert(NMon > 0u,  "NMon must be at least 1");

    OpcUaServerSized() {
        setVariableStorage(_values, _quality, NVars);
        setMonitoredItemStorage(_monItems, NMon);
    }

private:
    uint32_t      _values[NVars];
    uint8_t       _quality[NVars];
    ua_mon_item_t _monItems[NMon];
};

#endif /* MICRO_OPCUA_H */
