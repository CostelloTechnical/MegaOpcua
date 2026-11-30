#ifndef OPCUA_TRANSPORT_H
#define OPCUA_TRANSPORT_H

#include "opcua_platform.h"

typedef struct {
   void *ctx;
   /* Returns number of bytes currently available to read (>= 0) */
   int  (*available)(void *ctx);
   /* Reads up to len bytes; returns bytes read (>= 0) or -1 on error */
   int  (*read)(void *ctx, uint8_t *buf, size_t len);
   /* Writes len bytes; returns bytes written (>= 0) or -1 on error */
   int  (*write)(void *ctx, const uint8_t *buf, size_t len);
   /* Returns true if the underlying TCP connection is active */
   bool (*connected)(void *ctx);
   /* Closes the TCP connection */
   void (*close)(void *ctx);
   /* Monotonic millisecond clock */
   uint32_t (*millis_now)(void *ctx);
} ua_transport_t;

#endif /* OPCUA_TRANSPORT_H */
