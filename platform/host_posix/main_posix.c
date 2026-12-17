#define _POSIX_C_SOURCE 200809L
#include "opcua_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
   int fd;
} posix_ctx_t;

static int posix_available(void *ctx) {
   posix_ctx_t *p = (posix_ctx_t *)ctx;
   if (p->fd < 0) return 0;
   int bytes = 0;
   if (ioctl(p->fd, FIONREAD, &bytes) < 0) return 0;
   return bytes;
}

static int posix_read(void *ctx, uint8_t *buf, size_t len) {
   posix_ctx_t *p = (posix_ctx_t *)ctx;
   if (p->fd < 0) return -1;
   ssize_t n = recv(p->fd, buf, len, MSG_DONTWAIT);
   if (n == 0) {
       close(p->fd);
       p->fd = -1;
       return 0;
   }
   if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
   return (int)n;
}

static int posix_write(void *ctx, const uint8_t *buf, size_t len) {
   posix_ctx_t *p = (posix_ctx_t *)ctx;
   if (p->fd < 0) return -1;
   ssize_t n = send(p->fd, buf, len, 0);
   return (n < 0) ? -1 : (int)n;
}

static bool posix_connected(void *ctx) {
   posix_ctx_t *p = (posix_ctx_t *)ctx;
   if (p->fd < 0) return false;
   /* Mirror EthernetClient::connected(): detect an orderly peer shutdown
      (FIN) even when no data is pending, without consuming stream bytes. */
   uint8_t probe;
   ssize_t n = recv(p->fd, &probe, 1, MSG_PEEK | MSG_DONTWAIT);
   if (n == 0) return false;
   if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;
   return true;
}

static void posix_close(void *ctx) {
   posix_ctx_t *p = (posix_ctx_t *)ctx;
   if (p->fd >= 0) {
       close(p->fd);
       p->fd = -1;
   }
}

static uint32_t posix_millis(void *ctx) {
   (void)ctx;
   struct timespec ts;
   clock_gettime(CLOCK_MONOTONIC, &ts);
   return (uint32_t)(ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL);
}

/* ---- Stage 9 test hooks (host-only) -------------------------------
 * Environment variables switch the host binary into the library's
 * Stage 9 features:
 *   OPCUA_CUSTOM_ADDR=1   custom PROGMEM-style address space with
 *                         Byte/UInt16 variables and a read-only var
 *   OPCUA_CB_FILE=path    onWrite callback appends "vidx raw\n"
 *   OPCUA_QUAL_IDX=n      sets Uncertain quality on variable index n
 *   OPCUA_PUB_INTERVAL=n  publishing interval in ms (default 500)
 *   OPCUA_IDLE_TIMEOUT=n  idle/session timeout in ms (default 120000)
 *   OPCUA_KEEPALIVE=n     subscription keep-alive count (default 10)
 *   OPCUA_APP_URI=uri     custom application URI
 *   OPCUA_APP_NAME=name   custom application name
 *   OPCUA_AUTH_USER=name  require UserName/Password on ActivateSession
 *   OPCUA_AUTH_PASS=pass  (both default to anonymous-only when unset)
 */
static const ua_node_t stage9_custom_nodes[] = {
    UA_NODE_OBJECT(0, 84,   "Root",          0xFF),
    UA_NODE_OBJECT(0, 85,   "Objects",       0),
    UA_NODE_OBJECT(1, 2000, "CustomFolder",  1),
    UA_NODE_VAR_RW(1, 2001, "ByteValue",     2, UA_VT_BYTE,   0),
    UA_NODE_VAR_RW(1, 2002, "UInt16Value",   2, UA_VT_UINT16, 1),
    UA_NODE_VAR_RO(1, 2003, "ReadOnlyValue", 2, UA_VT_INT32,  2),
    UA_NODE_VAR_RW(1, 2004, "FloatValue",    2, UA_VT_FLOAT,  3),
};

static uint32_t stage9_values[16];
static uint8_t  stage9_quality[16];
static ua_mon_item_t stage9_mon_items[100];

static FILE *stage9_cb_file = NULL;

static void stage9_on_write(uint8_t vidx, uint32_t raw, void *ctx) {
    (void)ctx;
    if (stage9_cb_file != NULL) {
        fprintf(stage9_cb_file, "%u %lu\n", (unsigned)vidx,
                (unsigned long)raw);
        fflush(stage9_cb_file);
    }
}

static void stage9_apply_env(ua_server_t *srv) {
    const char *env;
    uint8_t var_count = UA_MAX_VARIABLES;

    if ((env = getenv("OPCUA_VAR_COUNT")) != NULL) {
        int n = atoi(env);
        if (n < 1) n = 1;
        if (n > 16) n = 16;
        var_count = (uint8_t)n;
    }
    ua_server_set_variable_storage(srv, stage9_values, stage9_quality,
                                   var_count);

    if ((env = getenv("OPCUA_CUSTOM_ADDR")) != NULL && env[0] == '1') {
        ua_server_set_address_space(srv, stage9_custom_nodes,
                                    (uint8_t)(sizeof(stage9_custom_nodes) /
                                              sizeof(stage9_custom_nodes[0])));
    }
    if ((env = getenv("OPCUA_MON_CAP")) != NULL) {
        int n = atoi(env);
        if (n < 1) n = 1;
        if (n > 100) n = 100;
        ua_server_set_monitored_item_storage(srv, stage9_mon_items,
                                             (uint8_t)n);
    }
    if ((env = getenv("OPCUA_CB_FILE")) != NULL) {
        stage9_cb_file = fopen(env, "a");
        ua_server_set_write_cb(srv, stage9_on_write, NULL);
    }
    if ((env = getenv("OPCUA_QUAL_IDX")) != NULL) {
        ua_server_set_quality(srv, (uint8_t)atoi(env), UA_QUAL_UNCERTAIN);
    }
    if ((env = getenv("OPCUA_PUB_INTERVAL")) != NULL) {
        ua_server_set_publish_interval(srv, (uint32_t)atoi(env));
    }
    if ((env = getenv("OPCUA_IDLE_TIMEOUT")) != NULL) {
        ua_server_set_idle_timeout(srv, (uint32_t)atoi(env));
    }
    if ((env = getenv("OPCUA_KEEPALIVE")) != NULL) {
        ua_server_set_keep_alive_count(srv, (uint16_t)atoi(env));
    }
    {
        const char *uri = getenv("OPCUA_APP_URI");
        const char *name = getenv("OPCUA_APP_NAME");
        if (uri != NULL || name != NULL) {
            ua_server_set_identity(srv, uri, name);
        }
    }
    {
        const char *user = getenv("OPCUA_AUTH_USER");
        const char *pass = getenv("OPCUA_AUTH_PASS");
        if (user != NULL) {
            ua_server_set_credentials(srv, user, pass);
        }
    }
}

int main(void) {
   int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
   int opt = 1;
   setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

   struct sockaddr_in addr = {0};
   addr.sin_family = AF_INET;
   addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   addr.sin_port = htons(4840);

   if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
       listen(listen_fd, 1) < 0) {
       perror("bind/listen");
       return 1;
   }
   fcntl(listen_fd, F_SETFL, O_NONBLOCK);

   posix_ctx_t pctx = { .fd = -1 };
   ua_transport_t io = {
       .ctx = &pctx,
       .available = posix_available,
       .read = posix_read,
       .write = posix_write,
       .connected = posix_connected,
       .close = posix_close,
       .millis_now = posix_millis
   };

   ua_server_t srv;
   ua_server_init(&srv);
   ua_server_set_endpoint(&srv, "opc.tcp://127.0.0.1:4840");
   stage9_apply_env(&srv);
   printf("Host OPC UA simulation server listening on 127.0.0.1:4840\n");
   fflush(stdout);

    for (;;) {
        /* Release a slot whose peer connected and closed before the first
         * poll saw it (mirrors OpcUaServer::poll(EthernetServer&) on AVR). */
        if (pctx.fd >= 0 && !posix_connected(&pctx)) {
            posix_close(&pctx);
        }
        if (pctx.fd < 0) {
            int cfd = accept(listen_fd, NULL, NULL);
            if (cfd >= 0) {
                pctx.fd = cfd;
            }
        }
       ua_server_poll(&srv, &io);
       struct timespec sleep_ts = { 0, 1000000 }; /* 1 ms */
       nanosleep(&sleep_ts, NULL);
   }
   return 0;
}
