#ifndef OPCUA_SERVER_H
#define OPCUA_SERVER_H

#include "opcua_platform.h"
#include "opcua_transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Number of 32-bit value slots captured by the streaming field parser */
#define UA_PARSER_SLOTS 8u
/* Maximum nodes captured per Browse/Read/Write request (results capped,
 * no ContinuationPoints — feasibility study §6.7). 8 covers UaExpert and
 * asyncua read_data_value() (5 attributes per node) with headroom. */
#ifndef UA_BROWSE_MAX_TARGETS
#define UA_BROWSE_MAX_TARGETS 8u
#endif

/* Max inline node name length (incl. NUL). Configurable so custom
 * address spaces can carry longer names; a longer literal fails
 * compilation instead of being truncated. */
#ifndef UA_NODE_NAME_MAX
#define UA_NODE_NAME_MAX 20u
#endif

/* Default live-variable storage size for the built-in address space
 * (storage itself is supplied by the sketch — see
 * ua_server_set_variable_storage()). */
#define UA_MAX_VARIABLES 8u

/* Builtin DataType NodeIds (OPC UA Part 6, ns 0) */
#define UA_VT_NONE    0u
#define UA_VT_BOOL    1u
#define UA_VT_BYTE    3u
#define UA_VT_INT16   4u
#define UA_VT_UINT16  5u
#define UA_VT_INT32   6u
#define UA_VT_UINT32  7u
#define UA_VT_FLOAT   10u
#define UA_VT_STRING  12u

/* Node classes & node flags (Stage 9) */
#define UA_NC_OBJECT         1u
#define UA_NC_VARIABLE       2u
#define UA_NC_REFERENCE_TYPE 32u
#define UA_NC_DATA_TYPE      64u
#define UA_NODE_FLAG_WRITABLE 0x01u

/* Per-variable DataValue quality (Stage 9) */
typedef enum {
    UA_QUAL_GOOD = 0,
    UA_QUAL_UNCERTAIN,
    UA_QUAL_BAD,
    UA_QUAL_BAD_SENSOR_FAILURE
} ua_quality_t;

/* Callback invoked immediately after a valid client Write (Stage 9) */
typedef void (*ua_write_cb_t)(uint8_t vidx, uint32_t raw, void *ctx);

/* Static PROGMEM node descriptor (user-definable address space, Stage 9).
 * Names are inline — no parallel name table is needed. */
typedef struct __attribute__((packed)) {
    uint8_t  ns;        /* namespace index (0 = NS0, 1 = user) */
    uint16_t id;        /* numeric NodeId within namespace     */
    uint8_t  nclass;    /* UA_NC_OBJECT / UA_NC_VARIABLE / ... */
    char     name[UA_NODE_NAME_MAX]; /* inline BrowseName, NUL-terminated */
    uint8_t  parent;    /* table index of parent, 0xFF = none  */
    uint8_t  vtype;     /* builtin DataType id (0 for objects) */
    uint8_t  vidx;      /* index into var_values[]             */
    uint8_t  flags;     /* UA_NODE_FLAG_WRITABLE               */
} ua_node_t;

/* Convenience macros for building custom PROGMEM address spaces */
#define UA_NODE_OBJECT(ns, id, name, parent) \
    {(ns), (id), UA_NC_OBJECT, (name), (parent), UA_VT_NONE, 0u, 0u}
#define UA_NODE_VAR_RO(ns, id, name, parent, vtype, vidx) \
    {(ns), (id), UA_NC_VARIABLE, (name), (parent), (vtype), (vidx), 0u}
#define UA_NODE_VAR_RW(ns, id, name, parent, vtype, vidx) \
    {(ns), (id), UA_NC_VARIABLE, (name), (parent), (vtype), (vidx), \
     UA_NODE_FLAG_WRITABLE}

/* Implicit NS0 parent sentinels: lets custom address spaces omit the
 * boilerplate Root (0,84) and Objects (0,85) rows. */
#define UA_ROOT     0xFDu
#define UA_OBJECTS  0xFEu

/* Hard cap on address-space size: ua_server_set_address_space() clamps
 * larger tables down to this value (protects the uint8_t node_count
 * field and bounds the internal NS0 metadata append). */
#define UA_MAX_NODES 240u

/* Namespace-1 shorthand macros for custom PROGMEM address spaces */
#define UA_FOLDER(id, name, parent)      UA_NODE_OBJECT(1u, (id), (name), (parent))
#define UA_BOOL_RO(id, name, p, vidx)    UA_NODE_VAR_RO(1u, (id), (name), (p), UA_VT_BOOL,   (vidx))
#define UA_BOOL_RW(id, name, p, vidx)    UA_NODE_VAR_RW(1u, (id), (name), (p), UA_VT_BOOL,   (vidx))
#define UA_BYTE_RO(id, name, p, vidx)    UA_NODE_VAR_RO(1u, (id), (name), (p), UA_VT_BYTE,   (vidx))
#define UA_BYTE_RW(id, name, p, vidx)    UA_NODE_VAR_RW(1u, (id), (name), (p), UA_VT_BYTE,   (vidx))
#define UA_INT16_RO(id, name, p, vidx)   UA_NODE_VAR_RO(1u, (id), (name), (p), UA_VT_INT16,  (vidx))
#define UA_INT16_RW(id, name, p, vidx)   UA_NODE_VAR_RW(1u, (id), (name), (p), UA_VT_INT16,  (vidx))
#define UA_UINT16_RO(id, name, p, vidx)  UA_NODE_VAR_RO(1u, (id), (name), (p), UA_VT_UINT16, (vidx))
#define UA_UINT16_RW(id, name, p, vidx)  UA_NODE_VAR_RW(1u, (id), (name), (p), UA_VT_UINT16, (vidx))
#define UA_INT32_RO(id, name, p, vidx)   UA_NODE_VAR_RO(1u, (id), (name), (p), UA_VT_INT32,  (vidx))
#define UA_INT32_RW(id, name, p, vidx)   UA_NODE_VAR_RW(1u, (id), (name), (p), UA_VT_INT32,  (vidx))
#define UA_UINT32_RO(id, name, p, vidx)  UA_NODE_VAR_RO(1u, (id), (name), (p), UA_VT_UINT32, (vidx))
#define UA_UINT32_RW(id, name, p, vidx)  UA_NODE_VAR_RW(1u, (id), (name), (p), UA_VT_UINT32, (vidx))
#define UA_FLOAT_RO(id, name, p, vidx)   UA_NODE_VAR_RO(1u, (id), (name), (p), UA_VT_FLOAT,  (vidx))
#define UA_FLOAT_RW(id, name, p, vidx)   UA_NODE_VAR_RW(1u, (id), (name), (p), UA_VT_FLOAT,  (vidx))

/* Subscription limits (Stage 8). 2 subscriptions: UaExpert opens one for
 * AddressSpaceModel (ModelChangeEvents) plus one for the DA view. */
#ifndef UA_MAX_SUBSCRIPTIONS
#define UA_MAX_SUBSCRIPTIONS 2u
#endif
#ifndef UA_MAX_MON_ITEMS
#define UA_MAX_MON_ITEMS     34u   /* e.g. all Controllino MAXI I/O points */
#endif
/* Monitored-item slots built into ua_server_t (the sketch can override
 * with a larger array via ua_server_set_monitored_item_storage()). */
#define UA_DEFAULT_MON_ITEMS 8u
#ifndef UA_PUB_QUEUE_SIZE
#define UA_PUB_QUEUE_SIZE    4u
#endif
#define UA_SUB_PUB_INTERVAL_MS  500u   /* revised publishing interval   */
#define UA_SUB_KEEPALIVE_COUNT  10u    /* revised max keep-alive count  */
#define UA_SUB_LIFETIME_COUNT   240u   /* revised lifetime count        */

/* Read targets get their own (larger) cap: UaExpert batches metadata
 * (DataType, ValueRank, AccessLevel, ...) for a whole dragged folder —
 * ~9-10 attributes per variable, so 128 covers a 12-variable folder
 * (~120 ReadValueIds) in one ReadRequest. The rd view (515 B) stays
 * the largest union member; +240 B of SRAM vs the 68-entry cap. */
#ifndef UA_READ_MAX_TARGETS
#define UA_READ_MAX_TARGETS  128u
#endif

typedef enum {
   UA_CONN_IDLE = 0,
   UA_CONN_CONNECTED
} ua_conn_state_t;

/* Incremental RX reader states (internal) */
typedef enum {
   UA_RX_HEADER = 0,   /* collecting the 8-byte OPC UA TCP header   */
   UA_RX_HDR_CID,      /* collecting SecureChannelId (OPN/MSG/CLO)  */
   UA_RX_BODY,         /* collecting fixed HEL body into scratch    */
   UA_RX_PARSE,        /* streaming field parser (OPN/MSG bodies)   */
   UA_RX_SKIP          /* draining remaining payload (streaming)    */
} ua_rx_state_t;

/*
 * Streaming field parser state (Stage 2).
 * Executes a PROGMEM step program byte-by-byte; no message is buffered.
 * Each step captures/validates one field of the wire structure.
 */
typedef struct {
   uint8_t  cur_op;        /* active operation                      */
   uint8_t  cur_dest;      /* target slot index for captures        */
   uint8_t  step;          /* current step index in the program     */
   uint32_t cur_arg;       /* expected value / skip count           */
   uint32_t cur_err;       /* status code used when the step fails  */
   uint8_t  phase;         /* per-op sub-phase (len vs. data)       */
   uint8_t  match_idx;     /* byte index inside MATCH op            */
   uint8_t  tmp_pos;
   uint8_t  tmp[8];        /* small accumulator (u32/NodeId ids)    */
   uint32_t skip_left;     /* bytes remaining in active skip        */
   int32_t  str_len;       /* length-prefixed field length          */
   uint32_t slots[UA_PARSER_SLOTS];
   uint8_t  nid_stage;     /* NodeId sub-state machine              */
   uint8_t  nid_enc;
   uint8_t  nid_need;
   uint8_t  nid_got;
   uint8_t  nid_ret;       /* return context after nested skip      */
   uint8_t  eo_stage;      /* ExtensionObject sub-state machine     */
   uint8_t  done;          /* program complete                      */
   uint8_t  prog_kind;     /* 1 = OPN program, 2 = MSG program      */
   uint8_t  cap_ns;        /* namespace of last captured NodeId     */
   /* Per-service capture targets: one MSG request carries exactly one of
    * nodesToBrowse / nodesToRead / nodesToWrite, so they share a union
    * (saves ~60 bytes of SRAM on AVR). */
   union {
       struct {
           uint8_t  browse_count; /* total nodesToBrowse entries        */
           uint8_t  browse_left;  /* entries still to parse             */
           uint8_t  browse_idx;   /* index of entry being parsed        */
           uint8_t  browse_ns[UA_BROWSE_MAX_TARGETS];
           uint32_t browse_id[UA_BROWSE_MAX_TARGETS];
       } br;
       /* Read request targets (Stage 6). Entries are narrowed to 4 bytes
        * so UaExpert's full TypeCache batch (~45 ReadValueIds) fits:
        * ns(1) + id(2, 0xFFFF sentinel when > 0xFFFE) +
        * attr(1, 0xFF sentinel when 0 or > 0xFE). */
       struct {
           uint8_t  read_count;
           uint8_t  read_left;
           uint8_t  read_idx;
           uint8_t  read_ns[UA_READ_MAX_TARGETS];
           uint16_t read_id[UA_READ_MAX_TARGETS];
           uint8_t  read_attr[UA_READ_MAX_TARGETS];
       } rd;
       struct {
           uint8_t  write_count;
           uint8_t  write_left;
           uint8_t  write_idx;
           uint8_t  write_ns[UA_BROWSE_MAX_TARGETS];
           uint32_t write_id[UA_BROWSE_MAX_TARGETS];
           uint32_t write_attr[UA_BROWSE_MAX_TARGETS];
           uint8_t  write_type[UA_BROWSE_MAX_TARGETS];
           uint32_t write_raw[UA_BROWSE_MAX_TARGETS];
       } wr;
       /* CreateMonitoredItems targets (Stage 8). Entries are narrowed
        * like the Read view: nid -> uint16 (0xFFFF sentinel when
        * > 0xFFFE), attr -> uint8 (0xFF sentinel when 0 or > 0xFE). */
       struct {
           uint8_t  mi_count;
           uint8_t  mi_left;
           uint8_t  mi_idx;
           uint8_t  mi_ns[UA_MAX_MON_ITEMS];
           uint16_t mi_nid[UA_MAX_MON_ITEMS];
           uint8_t  mi_attr[UA_MAX_MON_ITEMS];
           uint32_t mi_chandle[UA_MAX_MON_ITEMS];
       } mi;
       /* UInt32 id array (DeleteSubscriptions / DeleteMonitoredItems) */
       struct {
           uint8_t  ds_count;
           uint8_t  ds_left;
           uint8_t  ds_idx;
           uint32_t ds_ids[UA_MAX_MON_ITEMS];
       } ds;
       /* ActivateSession credentials check (Stage 9.4). The view backs
        * two parser ops (LocaleIds[] skip + UserIdentityToken compare),
        * so some scratch fields are shared per-op lifetime. */
       struct {
           uint8_t  auth_ok;    /* 1 if the token matched              */
           uint8_t  auth_fail;  /* 1 on any mismatch (Stage 9.4)       */
           uint8_t  str_left;   /* LocaleIds[] / strings remaining     */
           uint16_t cmp_pos;    /* byte-compare position               */
           uint16_t user_len;   /* scratch: token field length         */
           uint16_t pass_len;
           uint32_t body_left;  /* ExtObj body bytes remaining         */
           uint32_t tok_id;     /* UserIdentityToken TypeId            */
       } auth;
   } tgt;
} ua_parser_t;

/* Subscription state (Stage 8) — statically allocated, no heap. */
typedef struct {
   uint32_t sub_id;          /* monotonic id (1, 2, ...)             */
   uint32_t pub_interval_ms; /* revised publishing interval          */
   uint32_t last_pub_ms;     /* last due check (millis_now)          */
   uint32_t seq_num;         /* last sent notification sequence no.  */
   uint16_t max_keep_alive;  /* keep-alive after N idle intervals    */
   uint16_t keep_alive_cnt;
   uint8_t  active;
   uint8_t  enabled;
} ua_sub_t;

typedef struct {
   uint32_t mi_id;           /* monitored item id (1..N, monotonic)  */
   uint32_t client_handle;   /* echoed back in DataChangeNotification */
   uint32_t last_raw;        /* last sent value                      */
   uint8_t  sub_idx;         /* owning subscription                  */
   uint8_t  node_idx;        /* index into ua_nodes[]                */
   uint8_t  initial_sent;    /* first publish sends the current value */
   uint8_t  last_qual;       /* last sent quality (Stage 9)          */
   uint8_t  active;
} ua_mon_item_t;

typedef struct {
   uint32_t request_id;
   uint32_t request_handle;
} ua_pub_req_t;

typedef struct {
   ua_conn_state_t state;
   uint32_t last_activity_ms;

   /* Server configuration */
   const char *endpoint_url;   /* opc.tcp://<ip>:4840 (RAM string, no copy) */

   /* SecureChannel state (SecurityPolicy#None, single channel/session) */
   uint32_t channel_id;
   uint32_t token_id;
   uint32_t srv_seq;            /* next server sequence number        */
   uint32_t client_last_seq;    /* last client sequence number seen   */
   uint8_t  channel_active;
   uint8_t  pending_close;      /* CLO: drain body, then close        */

   /* Session state (single session, Stage 4) */
   uint32_t session_id;         /* numeric id behind SessionId NodeId     */
   uint32_t session_token_id;   /* numeric id behind AuthenticationToken */
   uint8_t  session_active;
   uint8_t  session_activated;  /* ActivateSession succeeded (Stage 9.4)  */

   /* TX assembly buffer (single-message responses, back-patched size) */
   uint8_t  tx_buf[UA_TX_BUFFER_SIZE];
   uint16_t tx_len;
   uint16_t tx_pos;

   /* Streaming frame reader: never buffers a full message.
    * header[0..7]  = MessageType(3) + ChunkType(1) + MessageSize(4)
    * header[8..11] = SecureChannelId (present in OPN/MSG/CLO only) */
   uint8_t  rx_state;
   uint8_t  header_pos;
   uint8_t  header[12];
   uint32_t body_len;       /* body bytes expected                */
   uint32_t body_pos;       /* body bytes consumed so far         */
   uint8_t  closing;        /* ERR/CLO seen -> close after TX flush */

   /* Fixed HEL body target (distinct from rx_scratch: no overlap) */
   uint8_t  body_fixed[UA_HEL_BODY_FIXED];

   /* Scratch for streaming field parsing (not a message buffer) */
   uint8_t  rx_scratch[UA_RX_SCRATCH_SIZE];

   /* Live variable storage (Stage 9.3: sketch-supplied, pointer-based).
    * NULL until ua_server_set_variable_storage() — an unconfigured
     * server serves only the NS0 metadata nodes and fails all
     * variable accesses safely. */
   uint32_t *var_values;
   uint8_t  *var_quality;
   uint8_t   var_count;

   /* Stage 9: custom identity (NULL = PROGMEM defaults) */
   const char *app_uri;
   const char *app_name;

   /* Stage 9: active PROGMEM address space (defaults to the built-in
    * 8-node tree; NS0 metadata nodes are always appended internally) */
   const ua_node_t *nodes;
   uint8_t node_count;

   /* Stage 9: write callback */
   ua_write_cb_t on_write;
   void *on_write_ctx;

   /* Stage 9.4: required credentials (NULL = anonymous only) */
   const char *auth_user;
   const char *auth_pass;

   /* Stage 9.1: revised publishing/sampling interval (ms) — the sketch
    * may change it at runtime (min 50 ms, default 500 ms) */
   uint32_t pub_interval_ms;

   /* Stage 9.2: idle/session timeout, keep-alive count, last error */
   uint32_t idle_timeout_ms;
   uint16_t keep_alive_count;
   uint32_t last_error;

   /* Subscription state (Stage 8) */
   ua_sub_t      subs[UA_MAX_SUBSCRIPTIONS];
   /* Monitored-item storage (Stage 9.3): points at the built-in
    * 8-slot fallback or a sketch-supplied array (see
    * ua_server_set_monitored_item_storage()). */
   ua_mon_item_t  default_mon_items[UA_DEFAULT_MON_ITEMS];
   ua_mon_item_t *mon_items;
   uint8_t        mon_item_cap;
   ua_pub_req_t  pub_q[UA_PUB_QUEUE_SIZE];
   uint8_t  pub_head;
   uint8_t  pub_tail;
   uint8_t  pub_count;

   ua_parser_t parser;
} ua_server_t;

void ua_server_init(ua_server_t *srv);
void ua_server_set_endpoint(ua_server_t *srv, const char *url);
void ua_server_poll(ua_server_t *srv, const ua_transport_t *io);

/* ---- Stage 9: library configuration & introspection ---------------- */

/* Custom application identity; NULL = built-in PROGMEM defaults. */
void ua_server_set_identity(ua_server_t *srv, const char *app_uri,
                            const char *app_name);

/* Replace the address space with a user PROGMEM table. Node names are
 * inline in each node. NS0 metadata (Organizes, ServerStatus.State,
 * NamespaceArray, DataType nodes) is provided by the library and needs
 * no entries in the user table. */
void ua_server_set_address_space(ua_server_t *srv, const ua_node_t *nodes,
                                 uint8_t node_count);

/* Stage 9.3: point the live-variable storage at sketch-owned arrays
 * (values + quality, both indexed by vidx). Zero-initializes both
 * arrays and seeds defaults for the active address space. */
void ua_server_set_variable_storage(ua_server_t *srv,
                                    uint32_t *values,
                                    uint8_t *quality,
                                    uint8_t count);

/* Stage 9.3: attach sketch-owned monitored-item storage. A NULL array
 * or zero capacity restores the built-in 8-slot fallback. */
void ua_server_set_monitored_item_storage(ua_server_t *srv,
                                          ua_mon_item_t *items,
                                          uint8_t capacity);

/* Stage 9.4: require username/password on ActivateSession.
 * NULL credentials (the default) keep anonymous-only mode. */
void ua_server_set_credentials(ua_server_t *srv,
                               const char *username,
                               const char *password);

/* Callback fired immediately after a valid client Write. */
void ua_server_set_write_cb(ua_server_t *srv, ua_write_cb_t cb, void *ctx);

/* Per-variable DataValue quality (ua_quality_t). */
void ua_server_set_quality(ua_server_t *srv, uint8_t vidx, uint8_t qual);

/* Health introspection. */
bool    ua_server_is_connected(const ua_server_t *srv);
bool    ua_server_has_session(const ua_server_t *srv);
uint8_t ua_server_active_subs(const ua_server_t *srv);
void    ua_server_disconnect(ua_server_t *srv);

/* Stage 9.1: publishing/sampling interval in ms (min 50 ms, default
 * 500 ms). Applies to subscriptions created afterwards and updates
 * active ones immediately. */
void     ua_server_set_publish_interval(ua_server_t *srv, uint32_t ms);
uint32_t ua_server_get_publish_interval(const ua_server_t *srv);

/* Stage 9.2: idle/session timeout (min 10000 ms, default 120000 ms),
 * subscription keep-alive count (min 1, default 10), and diagnostics. */
void     ua_server_set_idle_timeout(ua_server_t *srv, uint32_t ms);
uint32_t ua_server_get_idle_timeout(const ua_server_t *srv);
void     ua_server_set_keep_alive_count(ua_server_t *srv, uint16_t count);
uint16_t ua_server_get_keep_alive_count(const ua_server_t *srv);
uint32_t ua_server_last_error(const ua_server_t *srv);
void     ua_server_clear_last_error(ua_server_t *srv);

#ifdef __cplusplus
}
#endif

#endif /* OPCUA_SERVER_H */
