/*
 * MicroOpcUa.cpp — glue between the C++ transport interface and the
 * plain-C ua_transport_t vtable consumed by the core.
 */
#include "MicroOpcUa.h"

void OpcUaTransport::bind() {
    _t.ctx = this;
    _t.available = [](void *ctx) -> int {
        return static_cast<OpcUaTransport *>(ctx)->available();
    };
    _t.read = [](void *ctx, uint8_t *buf, size_t len) -> int {
        return static_cast<OpcUaTransport *>(ctx)->read(buf, len);
    };
    _t.write = [](void *ctx, const uint8_t *buf, size_t len) -> int {
        return static_cast<OpcUaTransport *>(ctx)->write(buf, len);
    };
    _t.connected = [](void *ctx) -> bool {
        return static_cast<OpcUaTransport *>(ctx)->connected();
    };
    _t.close = [](void *ctx) -> void {
        static_cast<OpcUaTransport *>(ctx)->close();
    };
    _t.millis_now = [](void *ctx) -> uint32_t {
        return static_cast<OpcUaTransport *>(ctx)->millisNow();
    };
}
