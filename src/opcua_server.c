#include "opcua_server.h"
#include <string.h>

/* =======================================================================
 * MicroOpcUa server core — Stages 1-9.4 (SecurityPolicy#None)
 *
 * - HEL/ACK, ERR, CLO messages with single-chunk framing (Stage 1)
 * - OpenSecureChannel (Issue + Renew) with asymmetric security header;
 *   MSG symmetric header, sequence-number & token validation (Stage 2)
 * - Discovery: GetEndpoints, FindServers (Stage 3)
 * - Session lifecycle: CreateSession / ActivateSession / CloseSession,
 *   anonymous or optional UserName/Password identity (Stages 4, 9.4)
 * - Browse / Read / Write with DataType metadata, per-variable quality,
 *   read-only flags and an onWrite callback (Stages 5, 6, 9)
 * - Subscriptions: Create/Modify/Delete, async Publish with keep-alives,
 *   DataChangeNotifications and MoreNotifications pagination (Stage 8)
 * - Runtime configuration (publish interval, idle timeout, keep-alive,
 *   variable/monitored-item storage, credentials) and lastError()
 *   diagnostics (Stages 9.1-9.4)
 *
 * Streaming design: bodies are consumed byte-by-byte by a PROGMEM step
 * program (see ua_parser_t); no message is ever buffered whole in SRAM.
 * ======================================================================= */

/* ---------------- Protocol constants ---------------- */

#define UA_CHUNK_FINAL      0x46u   /* 'F' */

/* Status codes (verified against opcua-asyncio / OPC UA NodeSet) */
#define UA_SC_BAD_DECODING_ERROR                0x80070000u
#define UA_SC_BAD_SERVICE_UNSUPPORTED           0x800B0000u
#define UA_SC_BAD_SECURITY_CHECKS_FAILED        0x80130000u
#define UA_SC_BAD_SECURITY_MODE_REJECTED        0x80540000u
#define UA_SC_BAD_TCP_MESSAGE_TYPE_INVALID      0x807E0000u
#define UA_SC_BAD_TCP_SECURE_CHANNEL_UNKNOWN    0x807F0000u
#define UA_SC_BAD_TCP_MESSAGE_TOO_LARGE         0x80800000u
#define UA_SC_BAD_SEQUENCE_NUMBER_INVALID       0x80880000u
#define UA_SC_BAD_PROTOCOL_VERSION_UNSUPPORTED  0x80BE0000u
#define UA_SC_BAD_SESSION_ID_INVALID            0x80250000u
#define UA_SC_BAD_SESSION_NOT_ACTIVATED         0x80270000u

/* Binary encoding NodeIds (Namespace 0, FourByte-encoded) */
#define UA_NID_OPEN_SECURE_CHANNEL_REQUEST   446u
#define UA_NID_OPEN_SECURE_CHANNEL_RESPONSE  449u
#define UA_NID_SERVICE_FAULT                 397u
#define UA_NID_FIND_SERVERS_REQUEST          422u
#define UA_NID_FIND_SERVERS_RESPONSE         425u
#define UA_NID_GET_ENDPOINTS_REQUEST         428u
#define UA_NID_GET_ENDPOINTS_RESPONSE        431u
#define UA_NID_CREATE_SESSION_REQUEST        461u
#define UA_NID_CREATE_SESSION_RESPONSE       464u
#define UA_NID_ACTIVATE_SESSION_REQUEST      467u
#define UA_NID_ACTIVATE_SESSION_RESPONSE     470u
#define UA_NID_CLOSE_SESSION_REQUEST         473u
#define UA_NID_CLOSE_SESSION_RESPONSE        476u
#define UA_NID_BROWSE_REQUEST                527u
#define UA_NID_BROWSE_RESPONSE               530u
#define UA_NID_READ_REQUEST                  631u
#define UA_NID_READ_RESPONSE                 634u
#define UA_NID_WRITE_REQUEST                 673u
#define UA_NID_WRITE_RESPONSE                676u
/* Subscription services (Stage 8) */
#define UA_NID_CREATE_SUBSCRIPTION_REQUEST   787u
#define UA_NID_CREATE_SUBSCRIPTION_RESPONSE  790u
#define UA_NID_MODIFY_SUBSCRIPTION_REQUEST   793u
#define UA_NID_MODIFY_SUBSCRIPTION_RESPONSE  796u
#define UA_NID_CREATE_MONITORED_ITEMS_REQUEST  751u
#define UA_NID_CREATE_MONITORED_ITEMS_RESPONSE  754u
#define UA_NID_PUBLISH_REQUEST               826u
#define UA_NID_PUBLISH_RESPONSE              829u
#define UA_NID_DELETE_SUBSCRIPTIONS_REQUEST  847u
#define UA_NID_DELETE_SUBSCRIPTIONS_RESPONSE 850u
#define UA_NID_DELETE_MONITORED_ITEMS_REQUEST  781u
#define UA_NID_DELETE_MONITORED_ITEMS_RESPONSE  784u
#define UA_NID_DATA_CHANGE_NOTIFICATION      811u

/* Reference types / statuses (Stage 5) */
#define UA_REF_ORGANIZES   35u
#define UA_SC_BAD_NODE_ID_UNKNOWN 0x80340000u

/* Stage 9.4: UserName identity & access denied */
#define UA_SC_BAD_USER_ACCESS_DENIED    0x801F0000u
#define UA_NID_USER_NAME_IDENTITY_TOKEN 324u

static const char UA_USER_POLICY[] UA_PROGMEM = "username";
#define UA_USER_POLICY_LEN (sizeof(UA_USER_POLICY) - 1u)

/* Builtin DataType NodeIds live in opcua_server.h (Stage 9). */

/* Variant builtin type ids for non-numeric values (Stage 6) */
#define UA_VT_WIRE_NODEID  17u
#define UA_VT_WIRE_QNAME   20u
#define UA_VT_WIRE_LTEXT   21u

/* Attribute ids (Stage 6) */
#define UA_ATTR_NODE_ID      1u
#define UA_ATTR_NODE_CLASS   2u
#define UA_ATTR_BROWSE_NAME  3u
#define UA_ATTR_DISPLAY_NAME 4u
#define UA_ATTR_VALUE       13u
#define UA_ATTR_DATA_TYPE   14u
#define UA_ATTR_VALUE_RANK  15u
#define UA_ATTR_ARRAY_DIMS  16u
#define UA_ATTR_ACCESS_LEVEL 17u
#define UA_ATTR_USER_ACCESS_LEVEL 18u
#define UA_ATTR_MIN_SAMPLING_INTERVAL 19u
#define UA_ATTR_HISTORIZING 20u

/* Statuses (Stage 6) */
#define UA_SC_BAD_ATTRIBUTE_ID_INVALID 0x80350000u
#define UA_SC_BAD_NOT_WRITABLE         0x803b0000u
#define UA_SC_BAD_TYPE_MISMATCH        0x80740000u

/* Statuses (Stage 8: subscriptions) */
#define UA_SC_BAD_SUBSCRIPTION_ID_INVALID     0x80280000u
#define UA_SC_BAD_MONITORED_ITEM_ID_INVALID   0x80420000u
#define UA_SC_BAD_TOO_MANY_SUBSCRIPTIONS      0x80770000u
#define UA_SC_BAD_TOO_MANY_MONITORED_ITEMS    0x80760000u
#define UA_SC_BAD_NO_SUBSCRIPTION             0x80790000u
#define UA_SC_BAD_TOO_MANY_PUBLISH_REQUESTS   0x807A0000u

/* AccessLevel: readable | writable */
#define UA_ACCESS_LEVEL_MASK 3u

/* Buffer negotiation (feasibility study §6.1): advertise the IEC 62541-6
 * minimum while streaming straight from the socket. */
#define UA_ADVERTISED_BUFFER_SIZE   8192u
#define UA_MAX_MESSAGE_SIZE         8192u
#define UA_IDLE_TIMEOUT_MS          120000u
/* Must comfortably exceed a client's keep-alive interval (UaExpert reads
 * ServerStatus.State at SessionTimeout/2) and is bounded above by the
 * RevisedSessionTimeout (1 h). */
/* RevisedSessionTimeout: 120000 ms (2 min). A client keep-aliving at
 * SessionTimeout/2 (60 s) then sits comfortably inside
 * UA_IDLE_TIMEOUT_MS (120 s); a dead connection is reaped in 2 min. */
#define UA_SESSION_TIMEOUT_MS       120000u
/* High word of the IEEE-754 bit pattern of 120000.0. */
#define UA_DEFAULT_LIFETIME_MS      3600000u

#define UA_ACK_MESSAGE_SIZE 28u  /* 8 header + 20 body          */
#define UA_ERR_FIXED_SIZE   16u  /* 8 header + UInt32 err + Int32 len */

/* OPN response: 12 hdr (incl. SecureChannelId) + (4+47)+4+4 asym hdr + 8
 * seq hdr + 4 TypeId + 24 ResponseHeader + 4 ServerProtocolVersion
 * + 20 SecurityToken + 4 ServerNonce */
#define UA_OPN_RESPONSE_SIZE 135u
/* ServiceFault: 12 hdr (incl. SecureChannelId) + 12 sym hdr + 4 NodeId
 * + 24 ResponseHeader */
#define UA_MSG_FAULT_SIZE     52u

static const char UA_POLICY_NONE[] UA_PROGMEM =
    "http://opcfoundation.org/UA/SecurityPolicy#None";
#define UA_POLICY_NONE_LEN 47u

/* Discovery metadata (PROGMEM: Flash-resident, Stage 3). */
static const char UA_APP_URI[] UA_PROGMEM = "urn:microopcua:server";
#define UA_APP_URI_LEN (sizeof(UA_APP_URI) - 1u)
static const char UA_PRODUCT_URI[] UA_PROGMEM = "urn:microopcua";
#define UA_PRODUCT_URI_LEN (sizeof(UA_PRODUCT_URI) - 1u)
static const char UA_APP_NAME[] UA_PROGMEM = "MicroOpcUa";
#define UA_APP_NAME_LEN (sizeof(UA_APP_NAME) - 1u)
static const char UA_ANON_POLICY[] UA_PROGMEM = "anonymous";
#define UA_ANON_POLICY_LEN (sizeof(UA_ANON_POLICY) - 1u)
static const char UA_TRANSPORT_PROFILE[] UA_PROGMEM =
    "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary";
#define UA_TRANSPORT_PROFILE_LEN (sizeof(UA_TRANSPORT_PROFILE) - 1u)

/* ---------------- Static address space (PROGMEM, Stage 5) ----------
 * Minimal Namespace 0 (Root, Objects) + one user folder with scalars.
 * All node metadata is Flash-resident; only values live in SRAM.      */

/* NodeClass values live in opcua_server.h (Stage 9). */

/* ns=0 NodeIds referenced by clients (UaExpert keep-alive / TypeCache). */
#define UA_NID_SERVER_STATUS_STATE 2259u  /* Server_ServerStatus_State */
#define UA_NID_ORGANIZES           35u    /* Organizes ReferenceType   */
#define UA_NID_NAMESPACE_ARRAY     2255u  /* Server_NamespaceArray     */

#define UA_NODE_ROOT     0u
#define UA_DEFAULT_NODE_COUNT 8u

/* User-visible address space (Stage 9: replaceable via
 * ua_server_set_address_space()). The 5 variables are writable. */
static const ua_node_t UA_PROGMEM ua_default_nodes[] = {
    UA_NODE_OBJECT(0, 84,   "Root",        0xFF),
    UA_NODE_OBJECT(0, 85,   "Objects",     0),
    UA_NODE_OBJECT(1, 1000, "Device",      1),
    UA_NODE_VAR_RW(1, 1001, "BoolValue",   2, UA_VT_BOOL,   0),
    UA_NODE_VAR_RW(1, 1002, "Int16Value",  2, UA_VT_INT16,  1),
    UA_NODE_VAR_RW(1, 1003, "Int32Value",  2, UA_VT_INT32,  2),
    UA_NODE_VAR_RW(1, 1004, "UInt32Value", 2, UA_VT_UINT32, 3),
    UA_NODE_VAR_RW(1, 1005, "FloatValue",  2, UA_VT_FLOAT,  4),
};

/* NS0 metadata nodes: always present, never part of the user address
 * space (parent 0xFF, not seeded, not writable). Meta-table indices are
 * srv->node_count .. srv->node_count + UA_META_COUNT - 1. */
static const char UA_META_NS0_URI[] UA_PROGMEM =
    "http://opcfoundation.org/UA/";
#define UA_META_NS0_URI_LEN (sizeof(UA_META_NS0_URI) - 1u)

#define UA_META_COUNT   13u
#define UA_META_ROOT    11u
#define UA_META_OBJECTS 12u

static const ua_node_t UA_PROGMEM ua_meta_nodes[UA_META_COUNT] = {
    {0, UA_NID_ORGANIZES, UA_NC_REFERENCE_TYPE, "Organizes", 0xFF,
     UA_VT_NONE, 0, 0},
    {0, UA_NID_SERVER_STATUS_STATE, UA_NC_VARIABLE, "State", 0xFF,
     UA_VT_INT32, 0, 0},
    {0, UA_NID_NAMESPACE_ARRAY, UA_NC_VARIABLE, "NamespaceArray", 0xFF,
     UA_VT_STRING, 0, 0},
    {0, 1,  UA_NC_DATA_TYPE, "Boolean", 0xFF, UA_VT_NONE, 0, 0},
    {0, 3,  UA_NC_DATA_TYPE, "Byte",    0xFF, UA_VT_NONE, 0, 0},
    {0, 4,  UA_NC_DATA_TYPE, "Int16",   0xFF, UA_VT_NONE, 0, 0},
    {0, 5,  UA_NC_DATA_TYPE, "UInt16",  0xFF, UA_VT_NONE, 0, 0},
    {0, 6,  UA_NC_DATA_TYPE, "Int32",   0xFF, UA_VT_NONE, 0, 0},
    {0, 7,  UA_NC_DATA_TYPE, "UInt32",  0xFF, UA_VT_NONE, 0, 0},
    {0, 10, UA_NC_DATA_TYPE, "Float",   0xFF, UA_VT_NONE, 0, 0},
    {0, 12, UA_NC_DATA_TYPE, "String",  0xFF, UA_VT_NONE, 0, 0},
    /* Implicit fallback tree roots (matched only when omitted by user) */
    {0, 84, UA_NC_OBJECT,    "Root",    0xFF,    UA_VT_NONE, 0, 0},
    {0, 85, UA_NC_OBJECT,    "Objects", UA_ROOT, UA_VT_NONE, 0, 0},
};

static ua_node_t ua_node_read(const ua_server_t *srv, uint8_t idx) {
    ua_node_t n;
    const ua_node_t *p = (idx < srv->node_count)
        ? &srv->nodes[idx]
        : &ua_meta_nodes[idx - srv->node_count];
    n.ns     = UA_PGM_READ_BYTE(&p->ns);
    n.id     = (uint16_t)UA_PGM_READ_WORD(&p->id);
    n.nclass = UA_PGM_READ_BYTE(&p->nclass);
    {
        uint8_t i;
        for (i = 0; i < UA_NODE_NAME_MAX; i++) {
            n.name[i] = (char)UA_PGM_READ_BYTE(&p->name[i]);
        }
        n.name[UA_NODE_NAME_MAX - 1u] = '\0';   /* guarantee termination */
    }
    n.parent = UA_PGM_READ_BYTE(&p->parent);
    n.vtype  = UA_PGM_READ_BYTE(&p->vtype);
    n.vidx   = UA_PGM_READ_BYTE(&p->vidx);
    n.flags  = UA_PGM_READ_BYTE(&p->flags);
    return n;
}

/* Table index of (ns,id) or -1 (spans the user table + NS0 metadata). */
static int ua_node_index(const ua_server_t *srv, uint8_t ns, uint32_t id) {
    for (uint8_t i = 0; i < srv->node_count + UA_META_COUNT; i++) {
        const ua_node_t n = ua_node_read(srv, i);
        if (n.ns == ns && (uint32_t)n.id == id) {
            return (int)i;
        }
    }
    return -1;
}

/* Encoded size of a supported builtin scalar type (0 = unsupported). */
static uint8_t ua_vt_size(uint8_t vt) {
    switch (vt) {
    case UA_VT_BOOL:    return 1u;
    case UA_VT_BYTE:    return 1u;
    case UA_VT_INT16:   return 2u;
    case UA_VT_UINT16:  return 2u;
    case UA_VT_INT32:   return 4u;
    case UA_VT_UINT32:  return 4u;
    case UA_VT_FLOAT:   return 4u;
    default:            return 0u;
    }
}

/* Encoded size for any builtin scalar the server can emit (superset of the
 * writable set: includes Byte for AccessLevel). */
static uint8_t ua_vt_enc_size(uint8_t vt) {
    if (vt == 3u) { /* Byte */
        return 1u;
    }
    return ua_vt_size(vt);
}

/* ERR reason strings live in Flash on AVR (PROGMEM), RAM on host. */
static const char UA_REASON_TYPE[]     UA_PROGMEM = "InvalidMessageType";
static const char UA_REASON_LARGE[]    UA_PROGMEM = "MessageTooLarge";
static const char UA_REASON_VERSION[]  UA_PROGMEM = "ProtocolVersionUnsupported";
static const char UA_REASON_DECODE[]   UA_PROGMEM = "DecodingError";
static const char UA_REASON_CHANNEL[]  UA_PROGMEM = "SecureChannelUnknown";
static const char UA_REASON_SECURITY[] UA_PROGMEM = "SecurityChecksFailed";
static const char UA_REASON_SEC_MODE[] UA_PROGMEM = "SecurityModeRejected";
static const char UA_REASON_SEQUENCE[] UA_PROGMEM = "SequenceNumberInvalid";

/* ---------------- Little-endian binary helpers ---------------- */

static uint32_t ua_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t ua_le16(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

static void ua_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t ua_pgm_strlen(const char *s) {
    uint32_t n = 0;
    while (UA_PGM_READ_BYTE(s + n) != 0u) {
        n++;
    }
    return n;
}

/* ---------------- TX assembly & flushing ---------------- */

static bool ua_tx_put(ua_server_t *srv, uint8_t b) {
    if (srv->tx_len >= UA_TX_BUFFER_SIZE) {
        return false;
    }
    srv->tx_buf[srv->tx_len++] = b;
    return true;
}

static bool ua_tx_put_le32(ua_server_t *srv, uint32_t v) {
    uint8_t b[4];
    ua_put_le32(b, v);
    for (int i = 0; i < 4; i++) {
        if (!ua_tx_put(srv, b[i])) {
            return false;
        }
    }
    return true;
}

static bool ua_tx_put_pgm(ua_server_t *srv, const char *s, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        if (!ua_tx_put(srv, (uint8_t)UA_PGM_READ_BYTE(s + i))) {
            return false;
        }
    }
    return true;
}

static void ua_tx_flush(ua_server_t *srv, const ua_transport_t *io) {
    while (srv->tx_pos < srv->tx_len) {
        int n = io->write(io->ctx, srv->tx_buf + srv->tx_pos,
                          (size_t)(srv->tx_len - srv->tx_pos));
        if (n <= 0) {
            return; /* retry on the next poll */
        }
        srv->tx_pos += (uint16_t)n;
    }
    srv->tx_len = 0;
    srv->tx_pos = 0;
}

static void ua_tx_begin(ua_server_t *srv) {
    srv->tx_len = 0;
    srv->tx_pos = 0;
}

/* ---------------- ERR / ACK senders ---------------- */

static const char *ua_err_reason(uint32_t code) {
    switch (code) {
    case UA_SC_BAD_TCP_MESSAGE_TYPE_INVALID:     return UA_REASON_TYPE;
    case UA_SC_BAD_TCP_MESSAGE_TOO_LARGE:        return UA_REASON_LARGE;
    case UA_SC_BAD_PROTOCOL_VERSION_UNSUPPORTED: return UA_REASON_VERSION;
    case UA_SC_BAD_TCP_SECURE_CHANNEL_UNKNOWN:   return UA_REASON_CHANNEL;
    case UA_SC_BAD_SECURITY_CHECKS_FAILED:       return UA_REASON_SECURITY;
    case UA_SC_BAD_SECURITY_MODE_REJECTED:       return UA_REASON_SEC_MODE;
    case UA_SC_BAD_SEQUENCE_NUMBER_INVALID:      return UA_REASON_SEQUENCE;
    default:                                     return UA_REASON_DECODE;
    }
}

/* Queue an ERR message and request connection close once it is flushed. */
static void ua_send_err(ua_server_t *srv, uint32_t code) {
    srv->last_error = code;   /* Stage 9.2: diagnostics */
    const char *reason = ua_err_reason(code);
    uint32_t rlen = ua_pgm_strlen(reason);
    uint32_t total = UA_ERR_FIXED_SIZE + rlen;

    ua_tx_begin(srv);
    if (total > UA_TX_BUFFER_SIZE ||
        !ua_tx_put(srv, (uint8_t)'E') || !ua_tx_put(srv, (uint8_t)'R') ||
        !ua_tx_put(srv, (uint8_t)'R') || !ua_tx_put(srv, UA_CHUNK_FINAL) ||
        !ua_tx_put_le32(srv, total) ||
        !ua_tx_put_le32(srv, code) ||
        !ua_tx_put_le32(srv, rlen)) {
        srv->tx_len = 0; /* drop the message, just close */
    } else {
        for (uint32_t i = 0; i < rlen; i++) {
            if (!ua_tx_put(srv, (uint8_t)UA_PGM_READ_BYTE(reason + i))) {
                break;
            }
        }
    }
    srv->closing = 1u;
}

static void ua_send_ack(ua_server_t *srv) {
    ua_tx_begin(srv);
    if (!ua_tx_put(srv, (uint8_t)'A') || !ua_tx_put(srv, (uint8_t)'C') ||
        !ua_tx_put(srv, (uint8_t)'K') || !ua_tx_put(srv, UA_CHUNK_FINAL) ||
        !ua_tx_put_le32(srv, UA_ACK_MESSAGE_SIZE) ||
        !ua_tx_put_le32(srv, 0u) ||                                /* ProtocolVersion */
        !ua_tx_put_le32(srv, UA_ADVERTISED_BUFFER_SIZE) ||         /* ReceiveBufferSize */
        !ua_tx_put_le32(srv, UA_ADVERTISED_BUFFER_SIZE) ||         /* SendBufferSize */
        !ua_tx_put_le32(srv, UA_MAX_MESSAGE_SIZE) ||               /* MaxMessageSize */
        !ua_tx_put_le32(srv, 0u)) {                                /* MaxChunkCount */
        srv->tx_len = 0; /* unreachable: ACK is 28 B << 1 KB */
    }
}

/* ---------------- Connection lifecycle ---------------- */

/* Monotonic per-boot identifiers (unique across reconnects). */
static uint32_t s_channel_counter = 0u;
static uint32_t s_token_counter = 0u;
static uint32_t s_session_counter = 0u;
static uint32_t s_session_token_counter = 0u;
static uint32_t s_sub_counter = 0u;   /* SubscriptionId (Stage 8)    */
static uint32_t s_mi_counter = 0u;    /* MonitoredItemId (Stage 8)   */

/* Deactivate every subscription, monitored item and queued publish
 * request (connection loss / CloseSession). */
static void ua_subs_clear(ua_server_t *srv) {
    memset(srv->subs, 0, sizeof(srv->subs));
    memset(srv->mon_items, 0, sizeof(srv->mon_items[0]) * srv->mon_item_cap);
    memset(srv->pub_q, 0, sizeof(srv->pub_q));
    srv->pub_head = 0u;
    srv->pub_tail = 0u;
    srv->pub_count = 0u;
}

static void ua_reset_conn(ua_server_t *srv) {
    srv->state = UA_CONN_IDLE;
    srv->closing = 0u;
    srv->rx_state = (uint8_t)UA_RX_HEADER;
    srv->header_pos = 0u;
    srv->body_len = 0u;
    srv->body_pos = 0u;
    srv->tx_len = 0u;
    srv->tx_pos = 0u;
    /* The SecureChannel dies with the TCP connection. */
    srv->channel_id = 0u;
    srv->token_id = 0u;
    srv->srv_seq = 0u;
    srv->client_last_seq = 0u;
    srv->channel_active = 0u;
    srv->pending_close = 0u;
    srv->session_id = 0u;
    srv->session_token_id = 0u;
    srv->session_active = 0u;
    srv->session_activated = 0u;
    /* Subscriptions die with the session/channel. */
    ua_subs_clear(srv);
    memset(&srv->parser, 0, sizeof(srv->parser));
}

/* ---------------- Streaming field parser ---------------- */

/* Parser operations executed against one body byte at a time. */
typedef enum {
    UA_OP_U32 = 0,        /* read UInt32 into slot[cur_dest]                 */
    UA_OP_U32_EQ,         /* read UInt32 into slot; must equal cur_arg       */
    UA_OP_SKIP,           /* skip cur_arg bytes                              */
    UA_OP_STR_SKIP,       /* Int32 length; -1/0 ok; else skip that many      */
    UA_OP_LEN_NONPOS,     /* Int32 length; must be <= 0 (cert fields)        */
    UA_OP_MATCH_NONE_URI, /* String; must equal the None security policy URI */
    UA_OP_NODEID_READ,    /* skip NodeId; capture numeric id into slot       */
    UA_OP_NODEID_SKIP,    /* skip NodeId                                     */
    UA_OP_EXTOBJ_SKIP,    /* skip ExtensionObject                            */
    UA_OP_TOKEN_CHECK,    /* UInt32; must equal the active TokenId           */
    UA_OP_SEQ_CHECK,      /* UInt32; must be strictly increasing             */
    UA_OP_BROWSE_ARRAY,   /* BrowseRequest.nodesToBrowse (capture targets)   */
    UA_OP_READ_ARRAY,     /* ReadRequest.nodesToRead (capture targets)       */
    UA_OP_WRITE_ARRAY,    /* WriteRequest.nodesToWrite (capture values)      */
    UA_OP_MONI_ARRAY,     /* CreateMonitoredItemsRequest.itemsToCreate       */
    UA_OP_U32_ARRAY,      /* UInt32[] of ids (delete services)               */
    UA_OP_STR_ARRAY_SKIP, /* String[] skipped (LocaleIds)                    */
    UA_OP_USER_TOKEN,     /* UserIdentityToken ExtObj (Stage 9.4)            */
    UA_OP_DONE
} ua_op_t;

typedef struct __attribute__((packed)) {
    uint8_t  op;
    uint8_t  dest;
    uint32_t arg;
    uint32_t err;
} ua_step_t;

static ua_step_t ua_step_load(const ua_step_t *s) {
    ua_step_t v;
    v.op   = UA_PGM_READ_BYTE(&s->op);
    v.dest = UA_PGM_READ_BYTE(&s->dest);
    v.arg  = UA_PGM_READ_DWORD(&s->arg);
    v.err  = UA_PGM_READ_DWORD(&s->err);
    return v;
}

/* OPN body: AsymmetricAlgorithmSecurityHeader + SequenceHeader +
 * OpenSecureChannelRequest (TypeId + RequestHeader + Parameters). */
static const ua_step_t UA_PROGMEM UA_PROG_OPN[] = {
    {UA_OP_MATCH_NONE_URI, 0, 0, UA_SC_BAD_SECURITY_CHECKS_FAILED},
    {UA_OP_LEN_NONPOS,     0, 0, UA_SC_BAD_SECURITY_CHECKS_FAILED}, /* SenderCertificate */
    {UA_OP_LEN_NONPOS,     0, 0, UA_SC_BAD_SECURITY_CHECKS_FAILED}, /* Thumbprint */
    {UA_OP_U32,            0, 0, 0},   /* SequenceNumber */
    {UA_OP_U32,            1, 0, 0},   /* RequestId */
    {UA_OP_NODEID_READ,    2, 0, UA_SC_BAD_DECODING_ERROR}, /* TypeId */
    {UA_OP_NODEID_SKIP,    0, 0, UA_SC_BAD_DECODING_ERROR}, /* AuthenticationToken */
    {UA_OP_SKIP,           0, 8, UA_SC_BAD_DECODING_ERROR}, /* Timestamp */
    {UA_OP_U32,            3, 0, 0},   /* RequestHandle */
    {UA_OP_SKIP,           0, 4, UA_SC_BAD_DECODING_ERROR}, /* ReturnDiagnostics */
    {UA_OP_STR_SKIP,       0, 0, UA_SC_BAD_DECODING_ERROR}, /* AuditEntryId */
    {UA_OP_SKIP,           0, 4, UA_SC_BAD_DECODING_ERROR}, /* TimeoutHint */
    {UA_OP_EXTOBJ_SKIP,    0, 0, UA_SC_BAD_DECODING_ERROR}, /* AdditionalHeader */
    {UA_OP_U32_EQ,         7, 0, UA_SC_BAD_PROTOCOL_VERSION_UNSUPPORTED}, /* ClientProtocolVersion */
    {UA_OP_U32,            4, 0, 0},   /* RequestType */
    {UA_OP_U32_EQ,         5, 1, UA_SC_BAD_SECURITY_MODE_REJECTED}, /* SecurityMode == None */
    {UA_OP_STR_SKIP,       0, 0, UA_SC_BAD_DECODING_ERROR}, /* ClientNonce */
    {UA_OP_U32,            6, 0, 0},   /* RequestedLifetime */
    {UA_OP_DONE,           0, 0, 0}
};

/* MSG body: SymmetricAlgorithmSecurityHeader (TokenId) + SequenceHeader +
 * common request prologue (TypeId + RequestHeader through AdditionalHeader).
 * The remaining request parameters are drained; the Stage 2 response is a
 * ServiceFault(Bad_ServiceUnsupported) for every service. */
static const ua_step_t UA_PROGMEM UA_PROG_MSG[] = {
    {UA_OP_TOKEN_CHECK, 0, 0, UA_SC_BAD_TCP_SECURE_CHANNEL_UNKNOWN},
    {UA_OP_SEQ_CHECK,   0, 0, UA_SC_BAD_SEQUENCE_NUMBER_INVALID},
    {UA_OP_U32,         1, 0, 0},   /* RequestId */
    {UA_OP_NODEID_READ, 2, 0, UA_SC_BAD_DECODING_ERROR}, /* service TypeId */
    {UA_OP_NODEID_SKIP, 0, 0, UA_SC_BAD_DECODING_ERROR}, /* AuthenticationToken */
    {UA_OP_SKIP,        0, 8, UA_SC_BAD_DECODING_ERROR}, /* Timestamp */
    {UA_OP_U32,         3, 0, 0},   /* RequestHandle */
    {UA_OP_SKIP,        0, 4, UA_SC_BAD_DECODING_ERROR}, /* ReturnDiagnostics */
    {UA_OP_STR_SKIP,    0, 0, UA_SC_BAD_DECODING_ERROR}, /* AuditEntryId */
    {UA_OP_SKIP,        0, 4, UA_SC_BAD_DECODING_ERROR}, /* TimeoutHint */
    {UA_OP_EXTOBJ_SKIP, 0, 0, UA_SC_BAD_DECODING_ERROR}, /* AdditionalHeader */
    {UA_OP_DONE,        0, 0, 0}
};

/* Browse tail program (chained after the MSG prologue): the remaining
 * BrowseRequest parameters (ViewDescription, limits, nodesToBrowse). */
static const ua_step_t UA_PROGMEM UA_PROG_BROWSE[] = {
    {UA_OP_NODEID_SKIP,  0, 0,  UA_SC_BAD_DECODING_ERROR}, /* View.ViewId */
    {UA_OP_SKIP,         0, 12, UA_SC_BAD_DECODING_ERROR}, /* Timestamp + ViewVersion */
    {UA_OP_SKIP,         0, 4,  UA_SC_BAD_DECODING_ERROR}, /* maxRefsPerNode */
    {UA_OP_BROWSE_ARRAY, 0, 0,  UA_SC_BAD_DECODING_ERROR}, /* nodesToBrowse */
    {UA_OP_DONE,         0, 0,  0}
};

/* Read tail program: maxAge(Double) + timestampsToReturn + nodesToRead. */
static const ua_step_t UA_PROGMEM UA_PROG_READ[] = {
    {UA_OP_SKIP,        0, 8,  UA_SC_BAD_DECODING_ERROR}, /* maxAge */
    {UA_OP_SKIP,        0, 4,  UA_SC_BAD_DECODING_ERROR}, /* timestampsToReturn */
    {UA_OP_READ_ARRAY,  0, 0,  UA_SC_BAD_DECODING_ERROR}, /* nodesToRead */
    {UA_OP_DONE,        0, 0,  0}
};

/* Write tail program: nodesToWrite (values captured). */
static const ua_step_t UA_PROGMEM UA_PROG_WRITE[] = {
    {UA_OP_WRITE_ARRAY, 0, 0,  UA_SC_BAD_DECODING_ERROR}, /* nodesToWrite */
    {UA_OP_DONE,        0, 0,  0}
};

/* CreateSubscription tail: parameters are validated structurally only —
 * the response reports fixed revised values (500 ms / 240 / 10).
 * Field order per Part 4: interval(8) + lifetime(4) + keepalive(4) +
 * maxNotifs(4) + PublishingEnabled(1) + Priority(1). */
static const ua_step_t UA_PROGMEM UA_PROG_CREATE_SUB[] = {
    {UA_OP_SKIP, 0, 8, UA_SC_BAD_DECODING_ERROR}, /* RequestedPublishingInterval */
    {UA_OP_SKIP, 0, 4, UA_SC_BAD_DECODING_ERROR}, /* RequestedLifetimeCount */
    {UA_OP_SKIP, 0, 4, UA_SC_BAD_DECODING_ERROR}, /* RequestedMaxKeepAliveCount */
    {UA_OP_SKIP, 0, 4, UA_SC_BAD_DECODING_ERROR}, /* MaxNotificationsPerPublish */
    {UA_OP_SKIP, 0, 1, UA_SC_BAD_DECODING_ERROR}, /* PublishingEnabled */
    {UA_OP_SKIP, 0, 1, UA_SC_BAD_DECODING_ERROR}, /* Priority */
    {UA_OP_DONE, 0, 0, 0}
};

/* ModifySubscription tail: SubscriptionId + parameters (skipped; the
 * response echoes the server's fixed revised values). */
static const ua_step_t UA_PROGMEM UA_PROG_MOD_SUB[] = {
    {UA_OP_U32,  4, 0, 0},                        /* SubscriptionId */
    {UA_OP_SKIP, 0, 8, UA_SC_BAD_DECODING_ERROR}, /* RequestedPublishingInterval */
    {UA_OP_SKIP, 0, 4, UA_SC_BAD_DECODING_ERROR}, /* RequestedLifetimeCount */
    {UA_OP_SKIP, 0, 4, UA_SC_BAD_DECODING_ERROR}, /* RequestedMaxKeepAliveCount */
    {UA_OP_SKIP, 0, 4, UA_SC_BAD_DECODING_ERROR}, /* MaxNotificationsPerPublish */
    {UA_OP_SKIP, 0, 1, UA_SC_BAD_DECODING_ERROR}, /* Priority */
    {UA_OP_DONE, 0, 0, 0}
};

/* CreateMonitoredItems tail: SubscriptionId + TimestampsToReturn +
 * ItemsToCreate[] (ReadValueId + MonitoringMode + MonitoringParameters). */
static const ua_step_t UA_PROGMEM UA_PROG_CREATE_MI[] = {
    {UA_OP_U32,         4, 0, 0},                   /* SubscriptionId */
    {UA_OP_SKIP,        0, 4, UA_SC_BAD_DECODING_ERROR}, /* TimestampsToReturn */
    {UA_OP_MONI_ARRAY,  0, 0, UA_SC_BAD_DECODING_ERROR}, /* ItemsToCreate[] */
    {UA_OP_DONE,        0, 0, 0}
};

/* DeleteSubscriptions tail: SubscriptionIds[] (max 2). */
static const ua_step_t UA_PROGMEM UA_PROG_DEL_SUBS[] = {
    {UA_OP_U32_ARRAY, 0, 2, UA_SC_BAD_DECODING_ERROR},
    {UA_OP_DONE,      0, 0, 0}
};

/* DeleteMonitoredItems tail: SubscriptionId + MonitoredItemIds[] —
 * Part 4 has NO TimestampsToReturn field in this request. */
static const ua_step_t UA_PROGMEM UA_PROG_DEL_MI[] = {
    {UA_OP_U32,       4, 0, 0},                                 /* SubscriptionId */
    {UA_OP_U32_ARRAY, 0, UA_MAX_MON_ITEMS, UA_SC_BAD_DECODING_ERROR}, /* MonitoredItemIds[] */
    {UA_OP_DONE,      0, 0, 0}
};

/* ActivateSession tail (Stage 9.4, chained only when credentials are
 * configured). After the UserIdentityToken ExtObj the remaining
 * UserTokenSignature bytes are drained by UA_RX_SKIP. */
static const ua_step_t UA_PROGMEM UA_PROG_ACTIVATE[] = {
    {UA_OP_STR_SKIP,       0, 0, UA_SC_BAD_DECODING_ERROR}, /* ClientSignature.Algorithm */
    {UA_OP_STR_SKIP,       0, 0, UA_SC_BAD_DECODING_ERROR}, /* ClientSignature.Signature */
    {UA_OP_LEN_NONPOS,     0, 0, UA_SC_BAD_DECODING_ERROR}, /* ClientSoftwareCertificates[] */
    {UA_OP_STR_ARRAY_SKIP, 0, 0, UA_SC_BAD_DECODING_ERROR}, /* LocaleIds[] */
    {UA_OP_USER_TOKEN,     0, 0, UA_SC_BAD_DECODING_ERROR}, /* UserIdentityToken ExtObj */
    {UA_OP_DONE,           0, 0, 0}
};

#define UA_PROG_KIND_NONE 0u
#define UA_PROG_KIND_OPN  1u
#define UA_PROG_KIND_MSG  2u
#define UA_PROG_KIND_BROWSE 3u
#define UA_PROG_KIND_READ   4u
#define UA_PROG_KIND_WRITE  5u
#define UA_PROG_KIND_CREATE_SUB 6u
#define UA_PROG_KIND_MOD_SUB    7u
#define UA_PROG_KIND_CREATE_MI  8u
#define UA_PROG_KIND_DEL_SUBS   9u
#define UA_PROG_KIND_DEL_MI     10u
#define UA_PROG_KIND_ACTIVATE   11u

static const ua_step_t *ua_prog_get(uint8_t kind) {
    if (kind == UA_PROG_KIND_MSG) {
        return UA_PROG_MSG;
    }
    if (kind == UA_PROG_KIND_BROWSE) {
        return UA_PROG_BROWSE;
    }
    if (kind == UA_PROG_KIND_READ) {
        return UA_PROG_READ;
    }
    if (kind == UA_PROG_KIND_WRITE) {
        return UA_PROG_WRITE;
    }
    if (kind == UA_PROG_KIND_CREATE_SUB) {
        return UA_PROG_CREATE_SUB;
    }
    if (kind == UA_PROG_KIND_MOD_SUB) {
        return UA_PROG_MOD_SUB;
    }
    if (kind == UA_PROG_KIND_CREATE_MI) {
        return UA_PROG_CREATE_MI;
    }
    if (kind == UA_PROG_KIND_DEL_SUBS) {
        return UA_PROG_DEL_SUBS;
    }
    if (kind == UA_PROG_KIND_DEL_MI) {
        return UA_PROG_DEL_MI;
    }
    if (kind == UA_PROG_KIND_ACTIVATE) {
        return UA_PROG_ACTIVATE;
    }
    return UA_PROG_OPN;
}

static void ua_parse_fail(ua_server_t *srv, uint32_t code) {
    ua_send_err(srv, code);
}

/* Load the current step into the parser cursor. */
static void ua_step_load_cur(ua_server_t *srv) {
    ua_parser_t *p = &srv->parser;
    const ua_step_t *prog = ua_prog_get(p->prog_kind);
    ua_step_t st = ua_step_load(prog + p->step);

    p->cur_op = st.op;
    p->cur_dest = st.dest;
    p->cur_arg = st.arg;
    p->cur_err = st.err;
    p->phase = 0u;
    p->match_idx = 0u;
    p->tmp_pos = 0u;
    p->nid_stage = 0u;
    p->nid_got = 0u;
    p->eo_stage = 0u;
    if (st.op == (uint8_t)UA_OP_SKIP) {
        p->skip_left = st.arg;
    } else {
        p->skip_left = 0u;
    }
}

static void ua_parser_init(ua_server_t *srv, uint8_t prog_kind) {
    ua_parser_t *p = &srv->parser;
    memset(p, 0, sizeof(*p));
    p->prog_kind = prog_kind;
    ua_step_load_cur(srv);
}

/* Chain to a service-specific tail program; captured slots survive. */
static void ua_parser_chain(ua_server_t *srv, uint8_t kind) {
    ua_parser_t *p = &srv->parser;
    p->prog_kind = kind;
    p->step = 0u;
    p->done = 0u;
    p->cap_ns = 0u;
    /* Clear the whole target union: relying on the br view's fields
     * aliasing the rd/wr views' first 3 bytes would be fragile. */
    memset(&p->tgt, 0, sizeof(p->tgt));
    ua_step_load_cur(srv);
}

/* NodeId sub-state machine: feed one byte; returns true when complete. */
static bool ua_nid_feed(ua_server_t *srv, uint8_t b, uint8_t capture) {
    ua_parser_t *p = &srv->parser;

    switch (p->nid_stage) {

    case 0: { /* encoding byte */
        const uint8_t type = b & 0x0Fu;
        if (type > 5u) {
            ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
            return false;
        }
        if (capture != 0u && (type == 3u || type == 4u || type == 5u)) {
            /* Captured ids must be numeric (service TypeIds). */
            ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
            return false;
        }
        p->nid_enc = b;
        p->nid_got = 0u;
        /* Identifier payload after the encoding byte:
         * 0x00 TwoByte = 1, 0x01 FourByte = 1 ns + UInt16 id,
         * 0x02 Numeric = UInt16 ns + UInt32 id, 0x04 Guid = 16. */
        if (type == 0u)      { p->nid_need = 1u;  p->nid_stage = 1u; }
        else if (type == 1u) { p->nid_need = 3u;  p->nid_stage = 1u; }
        else if (type == 2u) { p->nid_need = 6u;  p->nid_stage = 1u; }
        else if (type == 4u) { p->nid_need = 16u; p->nid_stage = 1u; }
        else                 { p->nid_need = 0u;  p->nid_stage = 2u; } /* String/BS len */
        return false;
    }

    case 1: { /* fixed-size identifier bytes */
        if (capture != 0u && p->tmp_pos < 6u) {
            p->tmp[p->tmp_pos++] = b;
        }
        p->nid_got++;
        if (p->nid_got < p->nid_need) {
            return false;
        }
        if (capture != 0u) {
            uint32_t id;
            uint8_t ns;
            const uint8_t type = p->nid_enc & 0x0Fu;
            if (type == 0u) {
                id = (uint32_t)p->tmp[0];
                ns = 0u;
            } else if (type == 2u) {
                /* Numeric: UInt16 ns + UInt32 id (tmp[0..5]). */
                ns = (uint8_t)ua_le16(p->tmp);
                id = ua_le32(p->tmp + 2u);
            } else {
                id = ua_le16(p->tmp + p->tmp_pos - 2u);
                if (type == 1u) {
                    ns = p->tmp[0];
                } else {
                    ns = (uint8_t)ua_le16(p->tmp); /* UInt16 namespace */
                }
            }
            p->cap_ns = ns;
            if (capture == 2u) {
                /* Browse target: store ns + id (capped). */
                if (p->tgt.br.browse_idx < UA_BROWSE_MAX_TARGETS) {
                    p->tgt.br.browse_ns[p->tgt.br.browse_idx] = ns;
                    p->tgt.br.browse_id[p->tgt.br.browse_idx] = id;
                }
            } else if (capture == 3u) {
                /* Read target (capped). Ids are narrowed to 16 bits —
                 * anything larger is unknown to this address space and
                 * reads back as BadNodeIdUnknown. */
                if (p->tgt.rd.read_idx < UA_READ_MAX_TARGETS) {
                    p->tgt.rd.read_ns[p->tgt.rd.read_idx] = ns;
                    p->tgt.rd.read_id[p->tgt.rd.read_idx] =
                        (id > 0xFFFEu) ? 0xFFFFu : (uint16_t)id;
                }
            } else if (capture == 4u) {
                /* Write target (capped). */
                if (p->tgt.wr.write_idx < UA_BROWSE_MAX_TARGETS) {
                    p->tgt.wr.write_ns[p->tgt.wr.write_idx] = ns;
                    p->tgt.wr.write_id[p->tgt.wr.write_idx] = id;
                }
            } else if (capture == 5u) {
                /* MonitoredItem target (capped; id narrowed to 16 bits —
                 * anything larger is unknown to this address space). */
                if (p->tgt.mi.mi_idx < UA_MAX_MON_ITEMS) {
                    p->tgt.mi.mi_ns[p->tgt.mi.mi_idx] = ns;
                    p->tgt.mi.mi_nid[p->tgt.mi.mi_idx] =
                        (id > 0xFFFEu) ? 0xFFFFu : (uint16_t)id;
                }
            } else if (capture == 6u) {
                /* UserIdentityToken TypeId (Stage 9.4). */
                p->tgt.auth.tok_id = id;
            } else {
                p->slots[p->cur_dest] = id;
            }
        }
        /* Fall through to flag handling below. */
        p->nid_stage = 8u; /* sentinel handled at the end */
        if (p->nid_enc & 0x80u) {
            p->nid_stage = 2u;
            p->nid_ret = 0u;
            p->tmp_pos = 0u;
            return false;
        }
        if (p->nid_enc & 0x40u) {
            p->nid_stage = 5u;
            p->nid_got = 0u;
            return false;
        }
        return true;
    }

    case 2: /* 4-byte length accumulation (identifier string / ns URI) */
        p->tmp[p->tmp_pos++] = b;
        if (p->tmp_pos < 4u) {
            return false;
        }
        {
            const int32_t len = (int32_t)ua_le32(p->tmp);
            if (len < 0 || len > 0xFFFF) {
                ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                return false;
            }
            p->str_len = len;
            if (len == 0) {
                if (p->nid_ret == 0u) {
                    /* zero-length identifier string: continue flags */
                    p->nid_enc &= (uint8_t)~0x80u;
                    if (p->nid_enc & 0x40u) {
                        p->nid_stage = 5u;
                        p->nid_got = 0u;
                        return false;
                    }
                    return true;
                }
                p->nid_enc &= (uint8_t)~0x80u; /* zero-length ns URI */
                if (p->nid_enc & 0x40u) {
                    p->nid_stage = 5u;
                    p->nid_got = 0u;
                    return false;
                }
                return true;
            }
            p->skip_left = (uint32_t)len;
            p->nid_stage = 3u;
        }
        return false;

    case 3: /* skip string bytes */
        p->skip_left--;
        if (p->skip_left != 0u) {
            return false;
        }
        if (p->nid_ret == 0u) {
            /* identifier string done -> namespace flags */
            if (p->nid_enc & 0x80u) {
                p->nid_stage = 2u;
                p->nid_ret = 1u;
                p->tmp_pos = 0u;
                return false;
            }
            if (p->nid_enc & 0x40u) {
                p->nid_stage = 5u;
                p->nid_got = 0u;
                return false;
            }
            return true;
        }
        /* namespace URI done */
        p->nid_enc &= (uint8_t)~0x80u;
        if (p->nid_enc & 0x40u) {
            p->nid_stage = 5u;
            p->nid_got = 0u;
            return false;
        }
        return true;

    case 5: /* skip serverIndex (UInt32) */
        p->nid_got++;
        if (p->nid_got < 4u) {
            return false;
        }
        return true;

    default:
        ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
        return false;
    }
}

/* ExtensionObject sub-state machine: returns true when complete. */
static bool ua_eo_feed(ua_server_t *srv, uint8_t b) {
    ua_parser_t *p = &srv->parser;

    switch (p->eo_stage) {

    case 0: /* embedded NodeId */
        if (ua_nid_feed(srv, b, 0u)) {
            p->eo_stage = 1u;
        }
        return false;

    case 1: /* encoding byte */
        if ((b & 0x3Fu) > 2u) {
            ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
            return false;
        }
        if (b == 0x00u) {
            return true; /* no body */
        }
        p->eo_stage = 2u;
        p->tmp_pos = 0u;
        return false;

    case 2: /* body length */
        p->tmp[p->tmp_pos++] = b;
        if (p->tmp_pos < 4u) {
            return false;
        }
        {
            const int32_t len = (int32_t)ua_le32(p->tmp);
            if (len < 0 || len > 0xFFFF) {
                ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                return false;
            }
            if (len == 0) {
                return true;
            }
            p->skip_left = (uint32_t)len;
            p->eo_stage = 3u;
        }
        return false;

    default: /* skip body */
        p->skip_left--;
        return (p->skip_left == 0u);
    }
}

/* Advance to the next program step (or mark the program done). */
static void ua_step_next(ua_server_t *srv) {
    ua_parser_t *p = &srv->parser;
    ua_step_t st;

    for (;;) {
        p->step++;
        st = ua_step_load(ua_prog_get(p->prog_kind) + p->step);
        if (st.op == (uint8_t)UA_OP_DONE) {
            p->done = 1u;
            return;
        }
        p->cur_op = st.op;
        p->cur_dest = st.dest;
        p->cur_arg = st.arg;
        p->cur_err = st.err;
        p->phase = 0u;
        p->match_idx = 0u;
        p->tmp_pos = 0u;
        p->nid_stage = 0u;
        p->nid_got = 0u;
        p->eo_stage = 0u;
        p->skip_left = (st.op == (uint8_t)UA_OP_SKIP) ? st.arg : 0u;
        return;
    }
}

/* Advance to the next WriteValue element, skipping the DataValue optional
 * fields (status / timestamps / picoseconds) selected by the mask. */
static void ua_write_elem_advance(ua_server_t *srv) {
    ua_parser_t *p = &srv->parser;
    p->tgt.wr.write_left--;
    if (p->tgt.wr.write_left > 0u) {
        p->tgt.wr.write_idx++;
        p->phase = 1u;
        p->nid_stage = 0u;
        p->nid_ret = 0u;
        p->tmp_pos = 0u;
    } else {
        ua_step_next(srv);
    }
}

static void ua_write_elem_next(ua_server_t *srv, uint8_t dv_mask) {
    ua_parser_t *p = &srv->parser;
    uint32_t skip = 0u;
    if (dv_mask & 0x02u) skip += 4u;   /* StatusCode */
    if (dv_mask & 0x04u) skip += 8u;   /* SourceTimestamp */
    if (dv_mask & 0x08u) skip += 8u;   /* ServerTimestamp */
    if (dv_mask & 0x10u) skip += 2u;   /* SourcePicoseconds */
    if (dv_mask & 0x20u) skip += 2u;   /* ServerPicoseconds */

    if (skip > 0u) {
        p->phase = 9u;
        p->skip_left = skip;
        return;
    }
    ua_write_elem_advance(srv);
}

/* Advance to the next ReadValueId element (or finish nodesToRead). */
static void ua_read_elem_advance(ua_server_t *srv) {
    ua_parser_t *p = &srv->parser;
    p->tgt.rd.read_left--;
    if (p->tgt.rd.read_left > 0u) {
        p->tgt.rd.read_idx++;
        p->phase = 1u;
        p->nid_stage = 0u;
        p->nid_ret = 0u;
        p->tmp_pos = 0u;
    } else {
        ua_step_next(srv);
    }
}

/* Finish the UserIdentityToken compare (Stage 9.4): publish the result
 * into the auth view, then close the step program. */
static void ua_auth_finish(ua_server_t *srv, ua_parser_t *p) {
    p->tgt.auth.auth_ok = (p->tgt.auth.auth_fail == 0u) ? 1u : 0u;
    ua_step_next(srv);
}

/* Feed one body byte through the active parser step. */
static void ua_parse_byte(ua_server_t *srv, uint8_t b) {
    ua_parser_t *p = &srv->parser;

    if (p->done != 0u) {
        return;
    }

    switch ((ua_op_t)p->cur_op) {

    case UA_OP_U32:
    case UA_OP_U32_EQ:
    case UA_OP_TOKEN_CHECK:
    case UA_OP_SEQ_CHECK:
        p->tmp[p->tmp_pos++] = b;
        if (p->tmp_pos < 4u) {
            return;
        }
        {
            const uint32_t v = ua_le32(p->tmp);
            if (p->cur_op == (uint8_t)UA_OP_TOKEN_CHECK) {
                if (!srv->channel_active || v != srv->token_id) {
                    ua_parse_fail(srv, p->cur_err);
                    return;
                }
            } else if (p->cur_op == (uint8_t)UA_OP_SEQ_CHECK) {
                /* Strictly increasing, wrap-safe via signed delta. */
                if ((int32_t)(v - srv->client_last_seq) <= 0) {
                    ua_parse_fail(srv, p->cur_err);
                    return;
                }
                srv->client_last_seq = v;
            } else {
                if (p->cur_op == (uint8_t)UA_OP_U32_EQ && v != p->cur_arg) {
                    ua_parse_fail(srv, p->cur_err);
                    return;
                }
                if (p->cur_dest < UA_PARSER_SLOTS) {
                    p->slots[p->cur_dest] = v;
                }
            }
        }
        ua_step_next(srv);
        return;

    case UA_OP_SKIP:
        p->skip_left--;
        if (p->skip_left == 0u) {
            ua_step_next(srv);
        }
        return;

    case UA_OP_STR_SKIP:
    case UA_OP_LEN_NONPOS:
        if (p->phase == 0u) {
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos < 4u) {
                return;
            }
            const int32_t len = (int32_t)ua_le32(p->tmp);
            if (p->cur_op == (uint8_t)UA_OP_LEN_NONPOS) {
                if (len > 0) {
                    ua_parse_fail(srv, p->cur_err);
                    return;
                }
                ua_step_next(srv);
                return;
            }
            if (len < 0) {
                if (len != -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                ua_step_next(srv); /* null string */
                return;
            }
            if (len == 0) {
                ua_step_next(srv);
                return;
            }
            p->phase = 1u;
            p->skip_left = (uint32_t)len;
            return;
        }
        p->skip_left--;
        if (p->skip_left == 0u) {
            ua_step_next(srv);
        }
        return;

    case UA_OP_MATCH_NONE_URI:
        if (p->phase == 0u) {
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos < 4u) {
                return;
            }
            {
                const int32_t len = (int32_t)ua_le32(p->tmp);
                if (len != (int32_t)UA_POLICY_NONE_LEN) {
                    ua_parse_fail(srv, p->cur_err);
                    return;
                }
                p->phase = 1u;
            }
            return;
        }
        {
            const uint8_t exp = (uint8_t)UA_PGM_READ_BYTE(UA_POLICY_NONE + p->match_idx);
            if (b != exp) {
                ua_parse_fail(srv, p->cur_err);
                return;
            }
            p->match_idx++;
            if (p->match_idx >= UA_POLICY_NONE_LEN) {
                ua_step_next(srv);
            }
        }
        return;

    case UA_OP_NODEID_READ:
    case UA_OP_NODEID_SKIP:
        if (ua_nid_feed(srv, b, (p->cur_op == (uint8_t)UA_OP_NODEID_READ) ? 1u : 0u)) {
            ua_step_next(srv);
        }
        return;

    case UA_OP_EXTOBJ_SKIP:
        if (ua_eo_feed(srv, b)) {
            ua_step_next(srv);
        }
        return;

    case UA_OP_BROWSE_ARRAY:
        switch (p->phase) {
        case 0: /* array length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                if (n < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                if (n <= 0) {
                    /* empty or null array: no elements follow */
                    p->tgt.br.browse_count = 0u;
                    p->tgt.br.browse_left = 0u;
                    ua_step_next(srv);
                    return;
                }
                p->tgt.br.browse_count = (n > (int32_t)255) ? 255u : (uint8_t)n;
                p->tgt.br.browse_left = p->tgt.br.browse_count;
                p->tgt.br.browse_idx = 0u;
                p->phase = 1u;
                p->nid_stage = 0u;
                p->nid_ret = 0u;
                p->tmp_pos = 0u;
            }
            return;
        case 1: /* target NodeId (capture ns + id) */
            if (ua_nid_feed(srv, b, 2u)) {
                p->phase = 2u;
                p->skip_left = 4u;
            }
            return;
        case 2: /* BrowseDirection enum */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->phase = 3u;
                p->nid_stage = 0u;
                p->nid_ret = 0u;
                p->tmp_pos = 0u;
            }
            return;
        case 3: /* referenceTypeId NodeId (skipped) */
            if (ua_nid_feed(srv, b, 0u)) {
                p->phase = 4u;
                p->skip_left = 1u;
            }
            return;
        case 4: /* includeSubtypes Boolean */
            p->phase = 5u;
            p->skip_left = 4u;
            return;
        case 5: /* nodeClassMask */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->phase = 6u;
                p->skip_left = 4u;
            }
            return;
        default: /* 6: resultMask; end of one BrowseDescription */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->tgt.br.browse_left--;
                if (p->tgt.br.browse_left > 0u) {
                    p->tgt.br.browse_idx++;
                    p->phase = 1u;
                    p->nid_stage = 0u;
                    p->nid_ret = 0u;
                    p->tmp_pos = 0u;
                } else {
                    ua_step_next(srv);
                }
            }
            return;
        }

    case UA_OP_READ_ARRAY:
        switch (p->phase) {
        case 0: /* array length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                if (n < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                if (n <= 0) {
                    /* empty or null array: no elements follow */
                    p->tgt.rd.read_count = 0u;
                    p->tgt.rd.read_left = 0u;
                    ua_step_next(srv);
                    return;
                }
                p->tgt.rd.read_count = (n > (int32_t)255) ? 255u : (uint8_t)n;
                p->tgt.rd.read_left = p->tgt.rd.read_count;
                p->tgt.rd.read_idx = 0u;
                p->phase = 1u;
                p->nid_stage = 0u;
                p->nid_ret = 0u;
                p->tmp_pos = 0u;
            }
            return;
        case 1: /* target NodeId (capture ns + id) */
            if (ua_nid_feed(srv, b, 3u)) {
                p->phase = 2u;
                p->tmp_pos = 0u;
            }
            return;
        case 2: /* attributeId UInt32 (capture) */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                if (p->tgt.rd.read_idx < UA_READ_MAX_TARGETS) {
                    /* narrowed to 8 bits: AttributeIds are 1..27; out-of-
                     * range values become the invalid sentinel 0xFF */
                    const uint32_t attr = ua_le32(p->tmp);
                    p->tgt.rd.read_attr[p->tgt.rd.read_idx] =
                        (attr == 0u || attr > 0xFEu) ? 0xFFu
                                                     : (uint8_t)attr;
                }
                p->phase = 3u;
                p->tmp_pos = 0u;
            }
            return;
        case 3: /* indexRange String: length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t len = (int32_t)ua_le32(p->tmp);
                if (len < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                p->skip_left = (len > 0) ? (uint32_t)len : 0u;
                p->phase = (len > 0) ? 4u : 5u;
                p->tmp_pos = 0u;
            }
            return;
        case 4: /* indexRange bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->phase = 5u;
            }
            return;
        case 5: /* dataEncoding QualifiedName: UInt16 ns */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 2u) {
                p->tmp_pos = 0u;
                p->phase = 6u;
            }
            return;
        case 6: /* dataEncoding name String: length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t len = (int32_t)ua_le32(p->tmp);
                if (len < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                if (len <= 0) {
                    /* null/empty name: element complete, no more bytes */
                    ua_read_elem_advance(srv);
                    return;
                }
                p->skip_left = (uint32_t)len;
                p->phase = 7u;
                p->tmp_pos = 0u;
            }
            return;
        case 7: /* dataEncoding name bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                /* element complete: advance immediately (no spare byte) */
                ua_read_elem_advance(srv);
            }
            return;
        default: /* element end (defensive) */
            ua_read_elem_advance(srv);
            return;
        }

    case UA_OP_WRITE_ARRAY:
        switch (p->phase) {
        case 0: /* array length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                if (n < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                if (n <= 0) {
                    /* empty or null array: no elements follow */
                    p->tgt.wr.write_count = 0u;
                    p->tgt.wr.write_left = 0u;
                    ua_step_next(srv);
                    return;
                }
                p->tgt.wr.write_count = (n > (int32_t)255) ? 255u : (uint8_t)n;
                p->tgt.wr.write_left = p->tgt.wr.write_count;
                p->tgt.wr.write_idx = 0u;
                p->phase = 1u;
                p->nid_stage = 0u;
                p->nid_ret = 0u;
                p->tmp_pos = 0u;
            }
            return;
        case 1: /* target NodeId (capture ns + id) */
            if (ua_nid_feed(srv, b, 4u)) {
                p->phase = 2u;
                p->tmp_pos = 0u;
            }
            return;
        case 2: /* attributeId UInt32 (capture) */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                if (p->tgt.wr.write_idx < UA_BROWSE_MAX_TARGETS) {
                    p->tgt.wr.write_attr[p->tgt.wr.write_idx] = ua_le32(p->tmp);
                }
                p->phase = 3u;
                p->tmp_pos = 0u;
            }
            return;
        case 3: /* indexRange String: length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t len = (int32_t)ua_le32(p->tmp);
                if (len < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                p->skip_left = (len > 0) ? (uint32_t)len : 0u;
                p->phase = (len > 0) ? 4u : 5u;
                p->tmp_pos = 0u;
            }
            return;
        case 4: /* indexRange bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->phase = 5u;
            }
            return;
        case 5: /* DataValue: encoding mask byte */
            if ((b & 0x01u) == 0u) {
                /* Value absent: no Variant follows. Honour the remaining
                 * optional-field bits, then advance. */
                if (p->tgt.wr.write_idx < UA_BROWSE_MAX_TARGETS) {
                    p->tgt.wr.write_type[p->tgt.wr.write_idx] = UA_VT_NONE;
                    p->tgt.wr.write_raw[p->tgt.wr.write_idx] = 0u;
                }
                ua_write_elem_next(srv, b);
                return;
            }
            p->tmp[0] = b; /* dv mask */
            p->phase = 6u;
            return;
        case 6: { /* Variant: encoding byte */
            const uint8_t dv_mask = p->tmp[0];
            if (b == 0u) {
                /* null Variant: no value written */
                if (p->tgt.wr.write_idx < UA_BROWSE_MAX_TARGETS) {
                    p->tgt.wr.write_type[p->tgt.wr.write_idx] = UA_VT_NONE;
                    p->tgt.wr.write_raw[p->tgt.wr.write_idx] = 0u;
                }
                ua_write_elem_next(srv, dv_mask);
                return;
            }
            const uint8_t vt = (uint8_t)(b & 0x3Fu);
            const uint8_t sz = ua_vt_size(vt);
            if ((b & 0xC0u) != 0u || sz == 0u) {
                /* arrays / unsupported types: abort the request */
                ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                return;
            }
            if (p->tgt.wr.write_idx < UA_BROWSE_MAX_TARGETS) {
                p->tgt.wr.write_type[p->tgt.wr.write_idx] = vt;
            }
            /* Zero the accumulator: 1-/2-byte values must not read
             * stale bytes from earlier elements. */
            p->tmp[2] = 0u;
            p->tmp[3] = 0u;
            p->tmp[4] = 0u;
            p->tmp[5] = 0u;
            p->skip_left = sz;
            p->tmp_pos = 0u;
            p->phase = 7u;
            return;
        }
        case 7: { /* Variant value bytes */
            if (p->tmp_pos < 4u) {
                p->tmp[2u + p->tmp_pos] = b;
            }
            p->tmp_pos++;
            p->skip_left--;
            if (p->skip_left == 0u) {
                if (p->tgt.wr.write_idx < UA_BROWSE_MAX_TARGETS) {
                    p->tgt.wr.write_raw[p->tgt.wr.write_idx] = ua_le32(p->tmp + 2u);
                }
                ua_write_elem_next(srv, p->tmp[0]);
            }
            return;
        }
        case 9: /* DataValue optional field bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                ua_write_elem_advance(srv);
            }
            return;
        default: /* element end (defensive) */
            ua_write_elem_advance(srv);
            return;
        }

    case UA_OP_MONI_ARRAY:
        switch (p->phase) {
        case 0: /* array length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                if (n < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                if (n <= 0) {
                    /* empty or null array: no items to create */
                    p->tgt.mi.mi_count = 0u;
                    p->tgt.mi.mi_left = 0u;
                    ua_step_next(srv);
                    return;
                }
                p->tgt.mi.mi_count =
                    (n > (int32_t)UA_MAX_MON_ITEMS) ? (uint8_t)UA_MAX_MON_ITEMS
                                                    : (uint8_t)n;
                p->tgt.mi.mi_left = p->tgt.mi.mi_count;
                p->tgt.mi.mi_idx = 0u;
                p->phase = 1u;
                p->nid_stage = 0u;
                p->nid_ret = 0u;
                p->eo_stage = 0u;   /* each item carries its own Filter */
                p->tmp_pos = 0u;
            }
            return;
        case 1: /* ItemToMonitor NodeId (capture ns + id) */
            if (ua_nid_feed(srv, b, 5u)) {
                /* clear the completion sentinel: the Filter ExtensionObject
                 * later in this same element reuses the NodeId parser */
                p->nid_stage = 0u;
                p->nid_got = 0u;
                p->phase = 2u;
                p->tmp_pos = 0u;
            }
            return;
        case 2: /* AttributeId UInt32 (capture) */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                if (p->tgt.mi.mi_idx < UA_MAX_MON_ITEMS) {
                    /* narrowed to 8 bits: AttributeIds are 1..27; out-of-
                     * range values become the invalid sentinel 0xFF */
                    const uint32_t attr = ua_le32(p->tmp);
                    p->tgt.mi.mi_attr[p->tgt.mi.mi_idx] =
                        (attr == 0u || attr > 0xFEu) ? 0xFFu
                                                     : (uint8_t)attr;
                }
                p->phase = 3u;
                p->tmp_pos = 0u;
            }
            return;
        case 3: /* indexRange String: length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t len = (int32_t)ua_le32(p->tmp);
                if (len < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                p->skip_left = (len > 0) ? (uint32_t)len : 0u;
                p->phase = (len > 0) ? 4u : 5u;
                p->tmp_pos = 0u;
            }
            return;
        case 4: /* indexRange bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->phase = 5u;
            }
            return;
        case 5: /* dataEncoding QualifiedName: UInt16 ns */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 2u) {
                p->tmp_pos = 0u;
                p->phase = 6u;
            }
            return;
        case 6: /* dataEncoding name String: length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t len = (int32_t)ua_le32(p->tmp);
                if (len < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                p->tmp_pos = 0u;
                if (len > 0) {
                    p->skip_left = (uint32_t)len;
                    p->phase = 7u;
                } else {
                    p->skip_left = 4u;   /* MonitoringMode enum follows */
                    p->phase = 8u;
                }
            }
            return;
        case 7: /* dataEncoding name bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->skip_left = 4u;   /* MonitoringMode enum follows */
                p->phase = 8u;
            }
            return;
        case 8: /* MonitoringMode bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->phase = 9u;
                p->tmp_pos = 0u;
            }
            return;
        case 9: /* RequestedParameters: ClientHandle UInt32 (capture) */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                if (p->tgt.mi.mi_idx < UA_MAX_MON_ITEMS) {
                    p->tgt.mi.mi_chandle[p->tgt.mi.mi_idx] = ua_le32(p->tmp);
                }
                p->skip_left = 8u;   /* SamplingInterval Double follows */
                p->phase = 10u;
                p->tmp_pos = 0u;
            }
            return;
        case 10: /* SamplingInterval bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->phase = 11u;
            }
            return;
        case 11: /* Filter ExtensionObject */
            if (ua_eo_feed(srv, b)) {
                p->skip_left = 4u;   /* QueueSize UInt32 follows */
                p->phase = 12u;
            }
            return;
        case 12: /* QueueSize bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->phase = 13u;
            }
            return;
        case 13: /* DiscardOldest Boolean (consumed here); elem complete */
            p->tgt.mi.mi_left--;
            if (p->tgt.mi.mi_left > 0u) {
                p->tgt.mi.mi_idx++;
                p->phase = 1u;
                p->nid_stage = 0u;
                p->nid_ret = 0u;
                p->eo_stage = 0u;   /* reset for the next item's Filter */
                p->tmp_pos = 0u;
            } else {
                ua_step_next(srv);
            }
            return;
        default: /* defensive */
            return;
        }

    case UA_OP_U32_ARRAY:
        switch (p->phase) {
        case 0: /* array length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                if (n < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                if (n <= 0) {
                    p->tgt.ds.ds_count = 0u;
                    p->tgt.ds.ds_left = 0u;
                    ua_step_next(srv);
                    return;
                }
                p->tgt.ds.ds_count =
                    (n > (int32_t)p->cur_arg) ? (uint8_t)p->cur_arg
                                              : (uint8_t)n;
                p->tgt.ds.ds_left = p->tgt.ds.ds_count;
                p->tgt.ds.ds_idx = 0u;
                p->phase = 1u;
                p->tmp_pos = 0u;
            }
            return;
        default: /* 1: one UInt32 id per 4 bytes */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                if (p->tgt.ds.ds_idx < UA_MAX_MON_ITEMS) {
                    p->tgt.ds.ds_ids[p->tgt.ds.ds_idx] = ua_le32(p->tmp);
                    p->tgt.ds.ds_idx++;
                }
                p->tmp_pos = 0u;
                p->tgt.ds.ds_left--;
                if (p->tgt.ds.ds_left == 0u) {
                    ua_step_next(srv);
                }
            }
            return;
        }

    case UA_OP_STR_ARRAY_SKIP:
        switch (p->phase) {
        case 0: /* array length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                if (n < -1) {
                    ua_parse_fail(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                if (n <= 0) {
                    ua_step_next(srv);
                    return;
                }
                p->tgt.auth.str_left = (n > 255) ? 255u : (uint8_t)n;
                p->phase = 1u;
                p->tmp_pos = 0u;
            }
            return;
        case 1: /* string length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                p->tmp_pos = 0u;
                if (n > 0) {
                    p->skip_left = (uint32_t)n;
                    p->phase = 2u;
                } else {
                    /* null / empty string */
                    p->tgt.auth.str_left--;
                    if (p->tgt.auth.str_left == 0u) {
                        ua_step_next(srv);
                    }
                }
            }
            return;
        default: /* 2: string bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->tgt.auth.str_left--;
                if (p->tgt.auth.str_left == 0u) {
                    ua_step_next(srv);
                } else {
                    p->phase = 1u;
                }
            }
            return;
        }

    case UA_OP_USER_TOKEN:
        switch (p->phase) {
        case 0: /* ExtObj TypeId NodeId (capture) */
            if (ua_nid_feed(srv, b, 6u)) {
                p->nid_stage = 0u;
                p->nid_got = 0u;
                /* Only the NS0 UserNameIdentityToken (i=324) is accepted;
                 * a foreign namespace must not alias onto it. */
                if ((p->cap_ns != 0u) ||
                    (p->tgt.auth.tok_id !=
                     UA_NID_USER_NAME_IDENTITY_TOKEN)) {
                    p->tgt.auth.auth_fail = 1u;
                }
                p->phase = 1u;
            }
            return;
        case 1: /* encoding byte */
            p->tgt.auth.body_left = 0u;
            p->tmp_pos = 0u;
            if (b == 0x01u) {
                p->phase = 2u;
            } else {
                /* 0x00 = no body (no credentials) or unsupported */
                p->tgt.auth.auth_fail = 1u;
                ua_auth_finish(srv, p);
            }
            return;
        case 2: /* ExtObj body length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                p->tgt.auth.body_left = ua_le32(p->tmp);
                p->tmp_pos = 0u;
                if (p->tgt.auth.body_left == 0u) {
                    /* A UserName token with no body carries no
                     * credentials: never let an empty token pass. */
                    p->tgt.auth.auth_fail = 1u;
                    ua_auth_finish(srv, p);
                } else if (p->tgt.auth.auth_fail != 0u) {
                    /* Case 0 already flagged a foreign-namespace or
                     * wrong-id token (incl. spoofed ns!=0 i=324): drain
                     * the body instead of parsing it as credentials. */
                    p->phase = 11u;              /* drain foreign token */
                } else {
                    p->phase = 3u;               /* PolicyId length */
                }
            }
            return;
        case 3: /* PolicyId String: length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                p->tmp_pos = 0u;
                if (n > 0) {
                    p->skip_left = (uint32_t)n;
                    p->phase = 4u;
                } else {
                    p->phase = 5u;               /* UserName length */
                }
            }
            return;
        case 4: /* PolicyId bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                p->phase = 5u;
            }
            return;
        case 5: /* UserName String: length accumulate + check */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                const uint16_t want = (srv->auth_user != 0)
                    ? (uint16_t)strlen(srv->auth_user) : 0u;
                p->tmp_pos = 0u;
                p->tgt.auth.user_len = (n < 0) ? 0u : (uint16_t)n;
                if ((srv->auth_user == 0) ||
                    (p->tgt.auth.user_len != want)) {
                    p->tgt.auth.auth_fail = 1u;
                }
                p->tgt.auth.cmp_pos = 0u;
                p->phase = (p->tgt.auth.user_len > 0u) ? 6u : 7u;
            }
            return;
        case 6: /* UserName bytes, compared against auth_user */
            /* A length mismatch has already failed the token; skip the
             * byte compare so cmp_pos can never run past the C string. */
            if (p->tgt.auth.auth_fail == 0u) {
                if (b != (uint8_t)srv->auth_user[p->tgt.auth.cmp_pos]) {
                    p->tgt.auth.auth_fail = 1u;
                }
            }
            p->tgt.auth.cmp_pos++;
            if (p->tgt.auth.cmp_pos == p->tgt.auth.user_len) {
                p->phase = 7u;                   /* Password length */
            }
            return;
        case 7: /* Password ByteString: length accumulate + check */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                /* Part 4: an absent sketch password counts as "". */
                const uint16_t want = (srv->auth_pass != 0)
                    ? (uint16_t)strlen(srv->auth_pass) : 0u;
                p->tmp_pos = 0u;
                p->tgt.auth.pass_len = (n < 0) ? 0u : (uint16_t)n;
                if (p->tgt.auth.pass_len != want) {
                    p->tgt.auth.auth_fail = 1u;
                }
                p->tgt.auth.cmp_pos = 0u;
                p->phase = (p->tgt.auth.pass_len > 0u) ? 8u : 9u;
            }
            return;
        case 8: /* Password bytes, compared against auth_pass */
            if (p->tgt.auth.auth_fail == 0u) {
                if (b != (uint8_t)srv->auth_pass[p->tgt.auth.cmp_pos]) {
                    p->tgt.auth.auth_fail = 1u;
                }
            }
            p->tgt.auth.cmp_pos++;
            if (p->tgt.auth.cmp_pos == p->tgt.auth.pass_len) {
                p->phase = 9u;                   /* EncryptionAlgorithm */
            }
            return;
        case 9: /* EncryptionAlgorithm String: length */
            p->tmp[p->tmp_pos++] = b;
            if (p->tmp_pos == 4u) {
                const int32_t n = (int32_t)ua_le32(p->tmp);
                p->tmp_pos = 0u;
                if (n > 0) {
                    p->skip_left = (uint32_t)n;
                    p->phase = 10u;
                } else {
                    ua_auth_finish(srv, p);
                }
            }
            return;
        case 10: /* EncryptionAlgorithm bytes */
            p->skip_left--;
            if (p->skip_left == 0u) {
                ua_auth_finish(srv, p);
            }
            return;
        case 11: /* drain foreign-token body bytes */
            p->tgt.auth.body_left--;
            if (p->tgt.auth.body_left == 0u) {
                ua_auth_finish(srv, p);
            }
            return;
        default:
            ua_auth_finish(srv, p);
            return;
        }

    case UA_OP_DONE:
    default:
        return;
    }
}

/* ---------------- Service dispatch (OPN complete / MSG complete) ------- */

static void ua_opn_complete(ua_server_t *srv) {
    const ua_parser_t *p = &srv->parser;

    if (p->slots[2] != UA_NID_OPEN_SECURE_CHANNEL_REQUEST) {
        ua_send_err(srv, UA_SC_BAD_DECODING_ERROR);
        return;
    }

    {
        const uint32_t req_type = p->slots[4]; /* 0=Issue, 1=Renew, 2=Reissue */
        if (req_type == 0u) {
            s_channel_counter++;
            srv->channel_id = s_channel_counter;
            s_token_counter++;
            srv->token_id = s_token_counter;
        } else if (req_type == 1u || req_type == 2u) {
            if (!srv->channel_active) {
                ua_send_err(srv, UA_SC_BAD_TCP_SECURE_CHANNEL_UNKNOWN);
                return;
            }
            s_token_counter++;
            srv->token_id = s_token_counter;
        } else {
            ua_send_err(srv, UA_SC_BAD_DECODING_ERROR);
            return;
        }
    }

    srv->channel_active = 1u;
    srv->srv_seq = 1u;
    srv->client_last_seq = p->slots[0];

    {
        uint32_t lifetime = p->slots[6];
        if (lifetime == 0u) {
            lifetime = UA_DEFAULT_LIFETIME_MS;
        }

        /* Build the OpenSecureChannelResponse. */
        ua_tx_begin(srv);
        if (!ua_tx_put(srv, (uint8_t)'O') || !ua_tx_put(srv, (uint8_t)'P') ||
            !ua_tx_put(srv, (uint8_t)'N') || !ua_tx_put(srv, UA_CHUNK_FINAL) ||
            !ua_tx_put_le32(srv, UA_OPN_RESPONSE_SIZE) ||
            !ua_tx_put_le32(srv, srv->channel_id) ||  /* SecureChannelId in header */
            !ua_tx_put_le32(srv, UA_POLICY_NONE_LEN) ||
            !ua_tx_put_pgm(srv, UA_POLICY_NONE, UA_POLICY_NONE_LEN) ||
            !ua_tx_put_le32(srv, 0xFFFFFFFFu) || /* SenderCertificate: null */
            !ua_tx_put_le32(srv, 0xFFFFFFFFu) || /* Thumbprint: null */
            !ua_tx_put_le32(srv, srv->srv_seq) ||
            !ua_tx_put_le32(srv, p->slots[1]) || /* RequestId echo */
            !ua_tx_put(srv, 0x01u) ||            /* FourByte NodeId */
            !ua_tx_put(srv, 0x00u) ||
            !ua_tx_put(srv, (uint8_t)(UA_NID_OPEN_SECURE_CHANNEL_RESPONSE & 0xFFu)) ||
            !ua_tx_put(srv, (uint8_t)(UA_NID_OPEN_SECURE_CHANNEL_RESPONSE >> 8)) ||
            !ua_tx_put_le32(srv, 0u) ||          /* ResponseHeader.Timestamp */
            !ua_tx_put_le32(srv, 0u) ||
            !ua_tx_put_le32(srv, p->slots[3]) || /* ResponseHeader.RequestHandle */
            !ua_tx_put_le32(srv, 0u) ||          /* ResponseHeader.StatusCode: Good */
            !ua_tx_put(srv, 0x00u) ||            /* ResponseHeader.ServiceDiagnostics */
            !ua_tx_put_le32(srv, 0u) ||          /* ResponseHeader.StringTable */
            !ua_tx_put(srv, 0x00u) ||            /* ResponseHeader.AdditionalHeader */
            !ua_tx_put(srv, 0x00u) ||
            !ua_tx_put(srv, 0x00u) ||
            !ua_tx_put_le32(srv, 0u) ||          /* ServerProtocolVersion */
            !ua_tx_put_le32(srv, srv->channel_id) ||
            !ua_tx_put_le32(srv, srv->token_id) ||
            !ua_tx_put_le32(srv, 0u) ||          /* CreatedAt (null DateTime) */
            !ua_tx_put_le32(srv, 0u) ||
            !ua_tx_put_le32(srv, lifetime) ||
            !ua_tx_put_le32(srv, 0xFFFFFFFFu)) { /* ServerNonce: null */
            srv->tx_len = 0;
        }
    }
}

/* ---------------- MSG response builders (Stage 3) ---------------- */

/* Back-patch the MessageSize placeholder (bytes 4..7 of the TX buffer). */
static void ua_tx_patch_size(ua_server_t *srv) {
    ua_put_le32(srv->tx_buf + 4u, (uint32_t)srv->tx_len);
}

/* Length-prefixed String from PROGMEM / RAM (NULL string = -1). */
static bool ua_tx_put_ram(ua_server_t *srv, const char *s, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        if (!ua_tx_put(srv, (uint8_t)s[i])) {
            return false;
        }
    }
    return true;
}

static bool ua_tx_put_pgm_str(ua_server_t *srv, const char *s, uint32_t len) {
    return ua_tx_put_le32(srv, len) && ua_tx_put_pgm(srv, s, len);
}

static bool ua_tx_put_ram_str(ua_server_t *srv, const char *s) {
    uint32_t len = 0;
    if (s != 0) {
        while (s[len] != 0u) {
            len++;
        }
    }
    if (!ua_tx_put_le32(srv, (s == 0) ? 0xFFFFFFFFu : (uint32_t)len)) {
        return false;
    }
    return ua_tx_put_ram(srv, s, len);
}

/* FourByte-encoded NodeId (namespace 0). */
static bool ua_tx_put_nid(ua_server_t *srv, uint32_t nid) {
    return ua_tx_put(srv, 0x01u) && ua_tx_put(srv, 0x00u) &&
           ua_tx_put(srv, (uint8_t)(nid & 0xFFu)) &&
           ua_tx_put(srv, (uint8_t)(nid >> 8));
}

/* ResponseHeader: Timestamp, RequestHandle, StatusCode, ServiceDiagnostics,
 * StringTable, AdditionalHeader (null). */
static bool ua_tx_put_response_header(ua_server_t *srv, uint32_t handle,
                                      uint32_t status) {
    return ua_tx_put_le32(srv, 0u) &&      /* Timestamp */
           ua_tx_put_le32(srv, 0u) &&
           ua_tx_put_le32(srv, handle) &&
           ua_tx_put_le32(srv, status) &&
           ua_tx_put(srv, 0x00u) &&        /* ServiceDiagnostics: null */
           ua_tx_put_le32(srv, 0u) &&      /* StringTable: empty */
           ua_tx_put(srv, 0x00u) &&        /* AdditionalHeader: null ExtObj */
           ua_tx_put(srv, 0x00u) &&
           ua_tx_put(srv, 0x00u);
}

/* ApplicationDescription (Server application, discovery URL = endpoint).
 * Stage 9: srv->app_uri / srv->app_name (RAM strings) override the
 * PROGMEM defaults when set via ua_server_set_identity(). Field order:
 * ApplicationUri, ProductUri, ApplicationName (LocalizedText), ... */
static bool ua_tx_put_app_description(ua_server_t *srv) {
    bool ok;
    if (srv->app_uri != 0) {
        ok = ua_tx_put_ram_str(srv, srv->app_uri) &&
             ua_tx_put_pgm_str(srv, UA_PRODUCT_URI, UA_PRODUCT_URI_LEN);
    } else {
        ok = ua_tx_put_pgm_str(srv, UA_APP_URI, UA_APP_URI_LEN) &&
             ua_tx_put_pgm_str(srv, UA_PRODUCT_URI, UA_PRODUCT_URI_LEN);
    }
    if (srv->app_name != 0) {
        ok = ok && ua_tx_put(srv, 0x02u) &&     /* LocalizedText: text only */
             ua_tx_put_ram_str(srv, srv->app_name);
    } else {
        ok = ok && ua_tx_put(srv, 0x02u) &&     /* LocalizedText: text only */
             ua_tx_put_pgm_str(srv, UA_APP_NAME, UA_APP_NAME_LEN);
    }
    return ok &&
           ua_tx_put_le32(srv, 0u) &&      /* ApplicationType: Server */
           ua_tx_put_le32(srv, 0xFFFFFFFFu) && /* GatewayServerUri: null */
           ua_tx_put_le32(srv, 0xFFFFFFFFu) && /* DiscoveryProfileUri: null */
           ua_tx_put_le32(srv, 1u) &&      /* DiscoveryUrls: 1 entry */
           ua_tx_put_ram_str(srv, srv->endpoint_url);
}

/* SignatureData with null algorithm and signature (None policy). */
static bool ua_tx_put_signature_data(ua_server_t *srv) {
    return ua_tx_put_le32(srv, 0xFFFFFFFFu) && /* AlgorithmId: null */
           ua_tx_put_le32(srv, 0xFFFFFFFFu);   /* Signature: null */
}

/* One EndpointDescription, as served by GetEndpoints. */
static bool ua_tx_put_endpoint_desc(ua_server_t *srv) {
    return ua_tx_put_ram_str(srv, srv->endpoint_url) &&
           ua_tx_put_app_description(srv) &&
           ua_tx_put_le32(srv, 0xFFFFFFFFu) && /* ServerCertificate: null */
           ua_tx_put_le32(srv, 1u) &&      /* SecurityMode: None */
           ua_tx_put_pgm_str(srv, UA_POLICY_NONE, UA_POLICY_NONE_LEN) &&
           ua_tx_put_le32(srv, 1u) &&      /* UserIdentityTokens: 1 entry */
           (srv->auth_user != 0
               ? (ua_tx_put_pgm_str(srv, UA_USER_POLICY, UA_USER_POLICY_LEN) &&
                  ua_tx_put_le32(srv, 1u))  /* TokenType: UserName */
               : (ua_tx_put_pgm_str(srv, UA_ANON_POLICY, UA_ANON_POLICY_LEN) &&
                  ua_tx_put_le32(srv, 0u))) && /* TokenType: Anonymous */
           ua_tx_put_le32(srv, 0xFFFFFFFFu) && /* IssuedTokenType: null */
           ua_tx_put_le32(srv, 0xFFFFFFFFu) && /* IssuerEndpointUrl: null */
           ua_tx_put_pgm_str(srv, UA_POLICY_NONE, UA_POLICY_NONE_LEN) &&
           ua_tx_put_pgm_str(srv, UA_TRANSPORT_PROFILE,
                             UA_TRANSPORT_PROFILE_LEN) &&
           ua_tx_put(srv, 0u);             /* SecurityLevel */
}

static bool ua_put_service_fault_body(ua_server_t *srv, uint32_t status) {
    srv->last_error = status;   /* Stage 9.2: diagnostics */
    const ua_parser_t *p = &srv->parser;
    return ua_tx_put_nid(srv, UA_NID_SERVICE_FAULT) &&
           ua_tx_put_response_header(srv, p->slots[3], status);
}

static bool ua_put_get_endpoints_body(ua_server_t *srv) {
    return ua_tx_put_nid(srv, UA_NID_GET_ENDPOINTS_RESPONSE) &&
           ua_tx_put_response_header(srv, srv->parser.slots[3], 0u) &&
           ua_tx_put_le32(srv, 1u) &&      /* Endpoints: 1 entry */
           ua_tx_put_endpoint_desc(srv);
}

static bool ua_put_find_servers_body(ua_server_t *srv) {
    return ua_tx_put_nid(srv, UA_NID_FIND_SERVERS_RESPONSE) &&
           ua_tx_put_response_header(srv, srv->parser.slots[3], 0u) &&
           ua_tx_put_le32(srv, 1u) &&      /* Servers: 1 entry */
           ua_tx_put_app_description(srv);
}

/* SessionId / AuthenticationToken: FourByte NodeIds. */
static bool ua_tx_put_session_ids(ua_server_t *srv) {
    return ua_tx_put(srv, 0x01u) && ua_tx_put(srv, 0x00u) &&
           ua_tx_put(srv, (uint8_t)(srv->session_id & 0xFFu)) &&
           ua_tx_put(srv, (uint8_t)(srv->session_id >> 8)) &&
           ua_tx_put(srv, 0x01u) && ua_tx_put(srv, 0x00u) &&
           ua_tx_put(srv, (uint8_t)(srv->session_token_id & 0xFFu)) &&
           ua_tx_put(srv, (uint8_t)(srv->session_token_id >> 8));
}

/* Encode a uint32_t as an exact IEEE-754 64-bit Double (little-endian),
 * using pure 32-bit shifts — avr-gcc 'double' is 32-bit, so no uint64_t
 * math is needed. */
static bool ua_tx_put_u32_as_double(ua_server_t *srv, uint32_t v) {
    if (v == 0u) {
        return ua_tx_put_le32(srv, 0u) && ua_tx_put_le32(srv, 0u);
    }
    uint8_t msb = 31u;
    while ((v & (1UL << msb)) == 0u) {
        msb--;
    }
    const uint32_t frac = v ^ (1UL << msb);
    uint32_t hi_mant;
    uint32_t lo;
    if (msb <= 20u) {
        hi_mant = frac << (20u - msb);
        lo = 0u;
    } else {
        const uint8_t rem = (uint8_t)(msb - 20u);
        hi_mant = frac >> rem;
        lo = frac << (32u - rem);
    }
    const uint32_t hi = (((uint32_t)1023u + msb) << 20) | hi_mant;
    return ua_tx_put_le32(srv, lo) && ua_tx_put_le32(srv, hi);
}

static bool ua_put_create_session_body(ua_server_t *srv) {
    return ua_tx_put_nid(srv, UA_NID_CREATE_SESSION_RESPONSE) &&
           ua_tx_put_response_header(srv, srv->parser.slots[3], 0u) &&
           ua_tx_put_session_ids(srv) &&
           /* RevisedSessionTimeout tracks the idle timeout (ms). */
           ua_tx_put_u32_as_double(srv, srv->idle_timeout_ms) &&
           ua_tx_put_le32(srv, 0xFFFFFFFFu) && /* ServerNonce: null */
           ua_tx_put_le32(srv, 0xFFFFFFFFu) && /* ServerCertificate: null */
           ua_tx_put_le32(srv, 1u) &&      /* ServerEndpoints: 1 entry */
           ua_tx_put_endpoint_desc(srv) &&
           ua_tx_put_le32(srv, 0u) &&      /* ServerSoftwareCertificates */
           ua_tx_put_signature_data(srv) &&/* ServerSignature */
           ua_tx_put_le32(srv, UA_MAX_MESSAGE_SIZE); /* MaxRequestMessageSize */
}

static bool ua_put_activate_session_body(ua_server_t *srv) {
    return ua_tx_put_nid(srv, UA_NID_ACTIVATE_SESSION_RESPONSE) &&
           ua_tx_put_response_header(srv, srv->parser.slots[3], 0u) &&
           ua_tx_put_le32(srv, 0xFFFFFFFFu) && /* ServerNonce: null */
           ua_tx_put_le32(srv, 0u) &&      /* Results: empty StatusCode[] */
           ua_tx_put_le32(srv, 0u);        /* DiagnosticInfos: empty */
}

static bool ua_put_close_session_body(ua_server_t *srv) {
    return ua_tx_put_nid(srv, UA_NID_CLOSE_SESSION_RESPONSE) &&
           ua_tx_put_response_header(srv, srv->parser.slots[3], 0u);
}

/* ---------------- Variant helpers (Stage 6) ---------------- */

/* Scalar variant of a supported builtin type from raw bits. */
static bool ua_tx_put_variant_raw(ua_server_t *srv, uint8_t vt, uint32_t raw) {
    if (!ua_tx_put(srv, vt)) {
        return false;
    }
    switch (ua_vt_enc_size(vt)) {
    case 1u:  return ua_tx_put(srv, (uint8_t)(raw & 0xFFu));
    case 2u:  return ua_tx_put(srv, (uint8_t)(raw & 0xFFu)) &&
                     ua_tx_put(srv, (uint8_t)((raw >> 8) & 0xFFu));
    default:  return ua_tx_put_le32(srv, raw);
    }
}

static bool ua_tx_put_variant_null(ua_server_t *srv) {
    return ua_tx_put(srv, 0x00u);
}

/* NodeId variant (builtin type 17, FourByte). */
static bool ua_tx_put_variant_nodeid(ua_server_t *srv, uint8_t ns, uint32_t id) {
    return ua_tx_put(srv, UA_VT_WIRE_NODEID) &&
           ua_tx_put(srv, 0x01u) && ua_tx_put(srv, ns) &&
           ua_tx_put(srv, (uint8_t)(id & 0xFFu)) &&
           ua_tx_put(srv, (uint8_t)((id >> 8) & 0xFFu));
}

/* QualifiedName variant (builtin type 20). */
/* QualifiedName variant (builtin type 20). The name is a RAM string
 * (copied from PROGMEM into the node struct). */
static bool ua_tx_put_variant_qname(ua_server_t *srv, uint8_t ns,
                                    const char *name, uint32_t len) {
    return ua_tx_put(srv, UA_VT_WIRE_QNAME) &&
           ua_tx_put(srv, ns) && ua_tx_put(srv, 0x00u) &&
           ua_tx_put_le32(srv, len) &&
           ua_tx_put_ram(srv, name, len);
}

/* LocalizedText variant (builtin type 21, text-only). */
static bool ua_tx_put_variant_ltext(ua_server_t *srv,
                                    const char *name, uint32_t len) {
    return ua_tx_put(srv, UA_VT_WIRE_LTEXT) &&
           ua_tx_put(srv, 0x02u) &&
           ua_tx_put_le32(srv, len) &&
           ua_tx_put_ram(srv, name, len);
}

/* ---------------- Read response builders (Stage 6) ---------------- */

/* Map a ua_quality_t to its OPC UA StatusCode (Stage 9). */
static uint32_t ua_qual_status(uint8_t q) {
    switch (q) {
    case UA_QUAL_UNCERTAIN:          return 0x40000000u;
    case UA_QUAL_BAD:                return 0x80000000u;
    case UA_QUAL_BAD_SENSOR_FAILURE: return 0x808F0000u;
    default:                         return 0u;
    }
}

/* One DataValue carrying an error (Status present, no Value). */
static bool ua_tx_put_dv_error(ua_server_t *srv, uint32_t status) {
    return ua_tx_put(srv, 0x02u) && ua_tx_put_le32(srv, status);
}

/* NULL-safe per-variable quality read: returns UA_QUAL_GOOD when the
 * quality table is unconfigured or vidx is out of range. */
static uint8_t ua_var_qual(const ua_server_t *srv, uint8_t vidx) {
    return (srv->var_quality != 0 && vidx < srv->var_count)
        ? srv->var_quality[vidx] : (uint8_t)UA_QUAL_GOOD;
}

static bool ua_tx_put_read_attr(ua_server_t *srv, const ua_node_t *n,
                                uint32_t attr) {
    const uint32_t name_len = (uint32_t)strlen(n->name);
    const char *name = n->name;
    /* NamespaceArray (ns=0, i=2255): read-only String[] variable with
     * its own attribute set (ValueRank 1). */
    const bool is_nsarray =
        (n->ns == 0u && n->id == UA_NID_NAMESPACE_ARRAY);

    /* Validate first: a DataValue error (mask 0x02) must not be appended
     * after a Value-present mask (0x01) — that corrupts the framing. */
    switch (attr) {
    case UA_ATTR_NODE_ID:
    case UA_ATTR_NODE_CLASS:
    case UA_ATTR_BROWSE_NAME:
    case UA_ATTR_DISPLAY_NAME:
        break;                       /* valid on every node class */
    case UA_ATTR_VALUE:
    case UA_ATTR_DATA_TYPE:
    case UA_ATTR_VALUE_RANK:
    case UA_ATTR_ACCESS_LEVEL:
    case UA_ATTR_USER_ACCESS_LEVEL:
        if (is_nsarray || n->nclass == UA_NC_VARIABLE) {
            /* variable backed by the value table? (ServerStatus.State is
             * served as a constant and needs no storage.) */
            if (is_nsarray ||
                (n->ns == 0u && n->id == UA_NID_SERVER_STATUS_STATE) ||
                (srv->var_values != 0 && n->vidx < srv->var_count)) {
                break;
            }
        }
        return ua_tx_put_dv_error(srv, UA_SC_BAD_ATTRIBUTE_ID_INVALID);
    case UA_ATTR_ARRAY_DIMS:
    case UA_ATTR_MIN_SAMPLING_INTERVAL:
    case UA_ATTR_HISTORIZING:
        if (n->nclass != UA_NC_VARIABLE) {
            return ua_tx_put_dv_error(srv, UA_SC_BAD_ATTRIBUTE_ID_INVALID);
        }
        break;
    default:
        return ua_tx_put_dv_error(srv, UA_SC_BAD_ATTRIBUTE_ID_INVALID);
    }

    /* DataValue mask: 0x03 (Value + StatusCode) only when the VALUE
     * attribute carries a non-Good quality; 0x01 otherwise. */
    {
        uint8_t dv_mask = 0x01u;
        if (attr == UA_ATTR_VALUE && !is_nsarray &&
            !(n->ns == 0u && n->id == UA_NID_SERVER_STATUS_STATE) &&
            ua_var_qual(srv, n->vidx) != UA_QUAL_GOOD) {
            dv_mask = 0x03u;
        }
        if (!ua_tx_put(srv, dv_mask)) {
            return false;
        }
    }
    switch (attr) {
    case UA_ATTR_NODE_ID:
        return ua_tx_put_variant_nodeid(srv, n->ns, n->id);
    case UA_ATTR_NODE_CLASS:
        return ua_tx_put_variant_raw(srv, UA_VT_INT32, n->nclass);
    case UA_ATTR_BROWSE_NAME:
        return ua_tx_put_variant_qname(srv, n->ns, name, name_len);
    case UA_ATTR_DISPLAY_NAME:
        return ua_tx_put_variant_ltext(srv, name, name_len);
    case UA_ATTR_VALUE:
        if (is_nsarray) {
            /* String[] with the NS0 URI + the application URI. */
            if (!ua_tx_put(srv, 0x8Cu) ||          /* String[], 1-D */
                !ua_tx_put_le32(srv, 2u)) {
                return false;
            }
            if (!ua_tx_put_le32(srv, UA_META_NS0_URI_LEN) ||
                !ua_tx_put_pgm(srv, UA_META_NS0_URI,
                               UA_META_NS0_URI_LEN)) {
                return false;
            }
            if (srv->app_uri != 0) {
                return ua_tx_put_ram_str(srv, srv->app_uri);
            }
            return ua_tx_put_pgm_str(srv, UA_APP_URI, UA_APP_URI_LEN);
        }
        if (n->ns == 0u && n->id == UA_NID_SERVER_STATUS_STATE) {
            /* ServerStatus.State: constant ServerState::Running (0) —
             * not backed by the value table, so a sketch can never
             * corrupt it. */
            return ua_tx_put_variant_raw(srv, UA_VT_INT32, 0u);
        }
        if (ua_var_qual(srv, n->vidx) != UA_QUAL_GOOD) {
            /* Non-Good quality: the 0x03 mask is already emitted —
             * append the Variant and the StatusCode. */
            return ua_tx_put_variant_raw(srv, n->vtype,
                                         srv->var_values[n->vidx]) &&
                   ua_tx_put_le32(srv,
                                  ua_qual_status(ua_var_qual(srv, n->vidx)));
        }
        return ua_tx_put_variant_raw(srv, n->vtype,
                                     srv->var_values[n->vidx]);
    case UA_ATTR_DATA_TYPE:
        return ua_tx_put_variant_nodeid(srv, 0u, n->vtype);
    case UA_ATTR_VALUE_RANK:
        if (is_nsarray) {
            return ua_tx_put_variant_raw(srv, UA_VT_INT32, 1u); /* 1-D */
        }
        return ua_tx_put_variant_raw(srv, UA_VT_INT32, 0xFFFFFFFFu); /* -1 */
    case UA_ATTR_ARRAY_DIMS:
        return ua_tx_put_variant_null(srv);
    case UA_ATTR_ACCESS_LEVEL:
    case UA_ATTR_USER_ACCESS_LEVEL:
        if (is_nsarray) {
            return ua_tx_put_variant_raw(srv, UA_VT_BYTE, 1u);
        }
        /* AccessLevel follows the node's writable flag: 3 = readable |
         * writable, 1 = readable only. */
        return ua_tx_put_variant_raw(
            srv, UA_VT_BYTE,
            (n->flags & UA_NODE_FLAG_WRITABLE) ? 3u : 1u);
    case UA_ATTR_MIN_SAMPLING_INTERVAL:
        /* Double (builtin 11, 8 bytes): bit pattern 0.0 built manually —
         * avr-gcc 'double' is 32-bit, so a literal would not do. */
        return ua_tx_put(srv, 0x0Bu) &&
               ua_tx_put_le32(srv, 0u) &&
               ua_tx_put_le32(srv, 0u);
    case UA_ATTR_HISTORIZING:
        return ua_tx_put_variant_raw(srv, UA_VT_BOOL, 0u);
    default:
        return ua_tx_put_dv_error(srv, UA_SC_BAD_ATTRIBUTE_ID_INVALID);
    }
}

static bool ua_put_read_body(ua_server_t *srv) {
    const ua_parser_t *p = &srv->parser;
    if (!ua_tx_put_nid(srv, UA_NID_READ_RESPONSE) ||
        !ua_tx_put_response_header(srv, p->slots[3], 0u) ||
        !ua_tx_put_le32(srv, p->tgt.rd.read_count)) {
        return false;
    }
    for (uint8_t i = 0; i < p->tgt.rd.read_count; i++) {
        int node = -1;
        if (i < UA_READ_MAX_TARGETS) {
            node = ua_node_index(srv, p->tgt.rd.read_ns[i],
                                 p->tgt.rd.read_id[i]);
        }
        if (node < 0) {
            if (!ua_tx_put_dv_error(srv, UA_SC_BAD_NODE_ID_UNKNOWN)) {
                return false;
            }
            continue;
        }
        const ua_node_t n = ua_node_read(srv, (uint8_t)node);
        if (!ua_tx_put_read_attr(srv, &n,
                                 (i < UA_READ_MAX_TARGETS)
                                     ? p->tgt.rd.read_attr[i] : 0xFFFFFFFFu)) {
            return false;
        }
    }
    return ua_tx_put_le32(srv, 0u);   /* DiagnosticInfos: empty array */
}

/* ---------------- Write response builders (Stage 6) ---------------- */

static bool ua_put_write_body(ua_server_t *srv) {
    const ua_parser_t *p = &srv->parser;
    if (!ua_tx_put_nid(srv, UA_NID_WRITE_RESPONSE) ||
        !ua_tx_put_response_header(srv, p->slots[3], 0u) ||
        !ua_tx_put_le32(srv, p->tgt.wr.write_count)) {
        return false;
    }
    for (uint8_t i = 0; i < p->tgt.wr.write_count; i++) {
        uint32_t status;
        if (i < UA_BROWSE_MAX_TARGETS) {
            const int node = ua_node_index(srv, p->tgt.wr.write_ns[i],
                                           p->tgt.wr.write_id[i]);
            if (node < 0) {
                status = UA_SC_BAD_NODE_ID_UNKNOWN;
            } else {
                const ua_node_t n = ua_node_read(srv, (uint8_t)node);
                const uint32_t attr = p->tgt.wr.write_attr[i];
                const uint8_t vt = p->tgt.wr.write_type[i];
                if (attr != UA_ATTR_VALUE ||
                    n.nclass != UA_NC_VARIABLE) {
                    status = UA_SC_BAD_ATTRIBUTE_ID_INVALID;
                } else if ((n.flags & UA_NODE_FLAG_WRITABLE) == 0u) {
                    /* Stage 9: read-only flag replaces the hardcoded
                     * ServerStatus.State check. */
                    status = UA_SC_BAD_NOT_WRITABLE;
                } else if (srv->var_values == 0 || n.vidx >= srv->var_count) {
                    /* misconfigured table or unconfigured storage */
                    status = UA_SC_BAD_ATTRIBUTE_ID_INVALID;
                } else if (vt != n.vtype) {
                    status = UA_SC_BAD_TYPE_MISMATCH;
                } else {
                    srv->var_values[n.vidx] = p->tgt.wr.write_raw[i];
                    if (srv->on_write != 0) {
                        srv->on_write(n.vidx, p->tgt.wr.write_raw[i],
                                      srv->on_write_ctx);
                    }
                    status = 0u;
                }
            }
        } else {
            status = UA_SC_BAD_NODE_ID_UNKNOWN; /* beyond capture capacity */
        }
        if (!ua_tx_put_le32(srv, status)) {
            return false;
        }
    }
    return ua_tx_put_le32(srv, 0u);   /* DiagnosticInfos: empty array */
}

/* ---------------- Browse response builders (Stage 5) ---------------- */

/* True when `child` hangs off table index parent_idx, resolving the
 * implicit UA_ROOT / UA_OBJECTS sentinels onto the meta-table roots. */
static bool ua_node_is_child(const ua_server_t *srv,
                             const ua_node_t *child,
                             uint8_t parent_idx) {
    if (child->parent == parent_idx) {
        return true;
    }
    if (child->parent == UA_ROOT) {
        return parent_idx == (uint8_t)(srv->node_count + UA_META_ROOT);
    }
    if (child->parent == UA_OBJECTS) {
        return parent_idx == (uint8_t)(srv->node_count + UA_META_OBJECTS);
    }
    return false;
}

/* Number of children of table index idx (Organizes hierarchy). */
static uint8_t ua_node_child_count(const ua_server_t *srv, uint8_t idx) {
    uint8_t cnt = 0u;
    for (uint8_t i = 0; i < srv->node_count + UA_META_COUNT; i++) {
        const ua_node_t n = ua_node_read(srv, i);
        if (ua_node_is_child(srv, &n, idx)) {
            cnt++;
        }
    }
    return cnt;
}

static bool ua_tx_put_reference(ua_server_t *srv, uint8_t child_idx) {
    const ua_node_t n = ua_node_read(srv, child_idx);
    const uint32_t name_len = (uint32_t)strlen(n.name);

    if (!ua_tx_put_nid(srv, UA_REF_ORGANIZES) ||   /* referenceTypeId */
        !ua_tx_put(srv, 0x01u)) {                  /* isForward */
        return false;
    }
    /* nodeId as ExpandedNodeId (FourByte, ns index): */
    if (!ua_tx_put(srv, 0x01u) || !ua_tx_put(srv, n.ns) ||
        !ua_tx_put(srv, (uint8_t)(n.id & 0xFFu)) ||
        !ua_tx_put(srv, (uint8_t)(n.id >> 8))) {
        return false;
    }
    if (!ua_tx_put(srv, n.ns) ||                   /* browseName ns: UInt16 */
        !ua_tx_put(srv, 0x00u) ||                  /*   (high byte, LE) */
        !ua_tx_put_le32(srv, name_len) ||          /* name String length */
        !ua_tx_put_ram(srv, n.name, name_len)) {
        return false;
    }
    if (!ua_tx_put(srv, 0x02u) ||                  /* displayName: text only */
        !ua_tx_put_le32(srv, name_len) ||          /* name String length */
        !ua_tx_put_ram(srv, n.name, name_len) ||
        !ua_tx_put_le32(srv, n.nclass) ||          /* nodeClass */
        !ua_tx_put(srv, 0x00u) ||                  /* typeDefinition: null */
        !ua_tx_put(srv, 0x00u)) {                  /*   ExpandedNodeId (TwoByte id 0) */
        return false;
    }
    return true;
}

static bool ua_put_browse_body(ua_server_t *srv) {
    const ua_parser_t *p = &srv->parser;
    if (!ua_tx_put_nid(srv, UA_NID_BROWSE_RESPONSE) ||
        !ua_tx_put_response_header(srv, p->slots[3], 0u) ||
        !ua_tx_put_le32(srv, p->tgt.br.browse_count)) {
        return false;
    }
    for (uint8_t i = 0; i < p->tgt.br.browse_count; i++) {
        int node = -1;
        if (i < UA_BROWSE_MAX_TARGETS) {
            node = ua_node_index(srv, p->tgt.br.browse_ns[i],
                                 p->tgt.br.browse_id[i]);
        }
        if (node < 0) {
            if (!ua_tx_put_le32(srv, UA_SC_BAD_NODE_ID_UNKNOWN) ||
                !ua_tx_put_le32(srv, 0xFFFFFFFFu) ||   /* continuation point */
                !ua_tx_put_le32(srv, 0u)) {            /* no references */
                return false;
            }
            continue;
        }
        if (!ua_tx_put_le32(srv, 0u) ||                /* StatusCode: Good */
            !ua_tx_put_le32(srv, 0xFFFFFFFFu) ||       /* continuation point */
            !ua_tx_put_le32(srv,
                            ua_node_child_count(srv, (uint8_t)node))) {
            return false;
        }
        for (uint8_t c = 0; c < srv->node_count + UA_META_COUNT; c++) {
            const ua_node_t n = ua_node_read(srv, c);
            if (ua_node_is_child(srv, &n, (uint8_t)node) &&
                !ua_tx_put_reference(srv, c)) {
                return false;
            }
        }
    }
    return ua_tx_put_le32(srv, 0u);   /* DiagnosticInfos: empty array */
}

/* MSG response prologue: 12-byte header (size back-patched) + sym header. */
static bool ua_tx_msg_prologue(ua_server_t *srv) {
    const ua_parser_t *p = &srv->parser;
    ua_tx_begin(srv);
    return ua_tx_put(srv, (uint8_t)'M') && ua_tx_put(srv, (uint8_t)'S') &&
           ua_tx_put(srv, (uint8_t)'G') && ua_tx_put(srv, UA_CHUNK_FINAL) &&
           ua_tx_put_le32(srv, 0u) &&        /* MessageSize: patched below */
           ua_tx_put_le32(srv, srv->channel_id) &&
           ua_tx_put_le32(srv, srv->token_id) &&
           ua_tx_put_le32(srv, ++srv->srv_seq) &&
           ua_tx_put_le32(srv, p->slots[1]); /* RequestId echo */
}

/* ---------------- Subscription services (Stage 8) ------------------- */

/* Find the active subscription with the given id, or -1. */
static int ua_sub_find(ua_server_t *srv, uint32_t sub_id) {
    for (uint8_t i = 0; i < UA_MAX_SUBSCRIPTIONS; i++) {
        if (srv->subs[i].active != 0u && srv->subs[i].sub_id == sub_id) {
            return (int)i;
        }
    }
    return -1;
}

/* Pending PublishRequest ring buffer. */
static bool ua_pub_push(ua_server_t *srv, uint32_t req_id, uint32_t handle) {
    if (srv->pub_count >= UA_PUB_QUEUE_SIZE) {
        return false;
    }
    srv->pub_q[srv->pub_head].request_id = req_id;
    srv->pub_q[srv->pub_head].request_handle = handle;
    srv->pub_head = (uint8_t)((srv->pub_head + 1u) % UA_PUB_QUEUE_SIZE);
    srv->pub_count++;
    return true;
}

static bool ua_pub_pop(ua_server_t *srv, uint32_t *req_id, uint32_t *handle) {
    if (srv->pub_count == 0u) {
        return false;
    }
    *req_id = srv->pub_q[srv->pub_tail].request_id;
    *handle = srv->pub_q[srv->pub_tail].request_handle;
    srv->pub_tail = (uint8_t)((srv->pub_tail + 1u) % UA_PUB_QUEUE_SIZE);
    srv->pub_count--;
    return true;
}

/* MSG prologue variant with an explicit RequestId (Publish responses are
 * built asynchronously, outside the parser context). */
static bool ua_tx_pub_prologue(ua_server_t *srv, uint32_t req_id) {
    ua_tx_begin(srv);
    return ua_tx_put(srv, (uint8_t)'M') && ua_tx_put(srv, (uint8_t)'S') &&
           ua_tx_put(srv, (uint8_t)'G') && ua_tx_put(srv, UA_CHUNK_FINAL) &&
           ua_tx_put_le32(srv, 0u) &&        /* MessageSize: patched below */
           ua_tx_put_le32(srv, srv->channel_id) &&
           ua_tx_put_le32(srv, srv->token_id) &&
           ua_tx_put_le32(srv, ++srv->srv_seq) &&
           ua_tx_put_le32(srv, req_id);
}

/* Immediate MSG ServiceFault (dispatch failure path). */
static void ua_send_service_fault(ua_server_t *srv, uint32_t status) {
    if (!ua_tx_msg_prologue(srv)) {
        srv->tx_len = 0u;
        ua_send_err(srv, UA_SC_BAD_TCP_MESSAGE_TOO_LARGE);
        return;
    }
    if (!ua_put_service_fault_body(srv, status)) {
        srv->tx_len = 0u;
        ua_send_err(srv, UA_SC_BAD_TCP_MESSAGE_TOO_LARGE);
        return;
    }
    ua_tx_patch_size(srv);
}

static bool ua_put_create_sub_body(ua_server_t *srv, uint32_t sub_id) {
    return ua_tx_put_nid(srv, UA_NID_CREATE_SUBSCRIPTION_RESPONSE) &&
           ua_tx_put_response_header(srv, srv->parser.slots[3], 0u) &&
           ua_tx_put_le32(srv, sub_id) &&
           ua_tx_put_u32_as_double(srv, srv->pub_interval_ms) && /* RevisedPublishingInterval */
           ua_tx_put_le32(srv, UA_SUB_LIFETIME_COUNT) &&
           ua_tx_put_le32(srv, srv->keep_alive_count);
}

/* One MonitoredItemCreateResult: every field is always encoded (no
 * encoding mask on result structures). */
static bool ua_put_mi_result(ua_server_t *srv, uint32_t status,
                             uint32_t mi_id) {
    return ua_tx_put_le32(srv, status) &&
           ua_tx_put_le32(srv, mi_id) &&
           ua_tx_put_u32_as_double(srv, srv->pub_interval_ms) && /* RevisedSamplingInterval */
           ua_tx_put_le32(srv, 1u) &&             /* RevisedQueueSize */
           ua_tx_put(srv, 0x00u) &&               /* FilterResult: null ExtObj */
           ua_tx_put(srv, 0x00u) &&
           ua_tx_put(srv, 0x00u);
}

static bool ua_put_create_mi_body(ua_server_t *srv) {
    const ua_parser_t *p = &srv->parser;
    const int sub = ua_sub_find(srv, p->slots[4]);

    if (!ua_tx_put_nid(srv, UA_NID_CREATE_MONITORED_ITEMS_RESPONSE) ||
        !ua_tx_put_response_header(srv, p->slots[3], 0u) ||
        !ua_tx_put_le32(srv, p->tgt.mi.mi_count)) {
        return false;
    }
    for (uint8_t i = 0; i < p->tgt.mi.mi_count; i++) {
        if (sub < 0) {
            if (!ua_put_mi_result(srv, UA_SC_BAD_SUBSCRIPTION_ID_INVALID, 0u)) {
                return false;
            }
            continue;
        }
        if (i >= UA_MAX_MON_ITEMS ||
            p->tgt.mi.mi_attr[i] != UA_ATTR_VALUE) {
            /* only the Value attribute is monitored */
            if (!ua_put_mi_result(srv, UA_SC_BAD_ATTRIBUTE_ID_INVALID, 0u)) {
                return false;
            }
            continue;
        }
        {
            const int node = ua_node_index(srv, p->tgt.mi.mi_ns[i],
                                           p->tgt.mi.mi_nid[i]);
            if (node < 0) {
                if (!ua_put_mi_result(srv, UA_SC_BAD_NODE_ID_UNKNOWN, 0u)) {
                    return false;
                }
                continue;
            }
            const ua_node_t n = ua_node_read(srv, (uint8_t)node);
            if (node >= (int)srv->node_count ||
                n.nclass != UA_NC_VARIABLE ||
                srv->var_values == 0 ||
                /* misconfigured custom table or unconfigured storage:
                 * never index past the value table */
                n.vidx >= srv->var_count) {
                /* NS0 metadata "variables" (ServerStatus.State,
                 * NamespaceArray) are constants served by the read
                 * builder — they are not backed by var_values, so they
                 * must never be monitored (a malformed variant would be
                 * published). */
                if (!ua_put_mi_result(srv, UA_SC_BAD_ATTRIBUTE_ID_INVALID,
                                      0u)) {
                    return false;
                }
                continue;
            }
            int slot = -1;
            for (uint8_t j = 0; j < srv->mon_item_cap; j++) {
                if (srv->mon_items[j].active == 0u) {
                    slot = (int)j;
                    break;
                }
            }
            if (slot < 0) {
                if (!ua_put_mi_result(srv,
                                      UA_SC_BAD_TOO_MANY_MONITORED_ITEMS,
                                      0u)) {
                    return false;
                }
                continue;
            }
            {
                ua_mon_item_t *mi = &srv->mon_items[slot];
                s_mi_counter++;
                mi->mi_id = s_mi_counter;
                mi->client_handle = p->tgt.mi.mi_chandle[i];
                mi->sub_idx = (uint8_t)sub;
                mi->node_idx = (uint8_t)node;
                mi->last_raw = srv->var_values[n.vidx];
                mi->initial_sent = 0u;
                mi->active = 1u;
                if (!ua_put_mi_result(srv, 0u, mi->mi_id)) {
                    return false;
                }
            }
        }
    }
    return ua_tx_put_le32(srv, 0u);   /* DiagnosticInfos: empty array */
}

static bool ua_put_delete_subs_body(ua_server_t *srv) {
    const ua_parser_t *p = &srv->parser;
    if (!ua_tx_put_nid(srv, UA_NID_DELETE_SUBSCRIPTIONS_RESPONSE) ||
        !ua_tx_put_response_header(srv, p->slots[3], 0u) ||
        !ua_tx_put_le32(srv, p->tgt.ds.ds_count)) {
        return false;
    }
    for (uint8_t i = 0; i < p->tgt.ds.ds_count; i++) {
        uint32_t status;
        if (i >= UA_MAX_MON_ITEMS) {
            status = UA_SC_BAD_SUBSCRIPTION_ID_INVALID;
        } else {
            const int sub = ua_sub_find(srv, p->tgt.ds.ds_ids[i]);
            if (sub < 0) {
                status = UA_SC_BAD_SUBSCRIPTION_ID_INVALID;
            } else {
                srv->subs[sub].active = 0u;
                srv->subs[sub].enabled = 0u;
                for (uint8_t j = 0; j < srv->mon_item_cap; j++) {
                    ua_mon_item_t *mi = &srv->mon_items[j];
                    if (mi->active != 0u && mi->sub_idx == (uint8_t)sub) {
                        mi->active = 0u;
                    }
                }
                /* Queued PublishRequests stay in pub_q: UaExpert keeps
                 * them in flight when it deletes a subscription, and
                 * silently dropping them stalls the client in
                 * BadWaitingForInitialData after the next subscription
                 * is created. ua_sub_tick() serves them from the new
                 * subscription; CloseSession/disconnect still clear the
                 * queue via ua_subs_clear(). */
                status = 0u;
            }
        }
        if (!ua_tx_put_le32(srv, status)) {
            return false;
        }
    }
    return ua_tx_put_le32(srv, 0u);   /* DiagnosticInfos: empty array */
}

static bool ua_put_delete_mi_body(ua_server_t *srv) {
    const ua_parser_t *p = &srv->parser;
    const int sub = ua_sub_find(srv, p->slots[4]);
    if (!ua_tx_put_nid(srv, UA_NID_DELETE_MONITORED_ITEMS_RESPONSE) ||
        !ua_tx_put_response_header(srv, p->slots[3], 0u) ||
        !ua_tx_put_le32(srv, p->tgt.ds.ds_count)) {
        return false;
    }
    for (uint8_t i = 0; i < p->tgt.ds.ds_count; i++) {
        uint32_t status = UA_SC_BAD_MONITORED_ITEM_ID_INVALID;
        if (sub < 0) {
            status = UA_SC_BAD_SUBSCRIPTION_ID_INVALID;
        } else if (i < UA_MAX_MON_ITEMS) {
            for (uint8_t j = 0; j < srv->mon_item_cap; j++) {
                ua_mon_item_t *mi = &srv->mon_items[j];
                if (mi->active != 0u && mi->sub_idx == (uint8_t)sub &&
                    mi->mi_id == p->tgt.ds.ds_ids[i]) {
                    mi->active = 0u;
                    status = 0u;
                    break;
                }
            }
        }
        if (!ua_tx_put_le32(srv, status)) {
            return false;
        }
    }
    return ua_tx_put_le32(srv, 0u);   /* DiagnosticInfos: empty array */
}

/* One PublishResponse. keepalive != 0 sends an empty NotificationMessage
 * with SequenceNumber = seq_num + 1 (per Part 4, the next sequence
 * number, without consuming it).
 *
 * Stage 9.4: items are packed until the TX-buffer budget is exhausted;
 * items that do not fit stay "changed" (initial_sent/last_raw are only
 * updated for emitted items) and MoreNotifications is set true, so the
 * next queued PublishRequest carries the remainder. */
#define UA_PUBLISH_ITEM_MAX 14u  /* handle(4) + mask(1) + variant(<=5) + status(4) */
static bool ua_put_publish_response(ua_server_t *srv, uint8_t sub_idx,
                                    uint32_t req_id, uint32_t req_handle,
                                    uint8_t keepalive) {
    ua_sub_t *sub = &srv->subs[sub_idx];
    uint16_t body_len_pos = 0u;
    uint16_t more_pos = 0u;
    uint8_t changed = 0u;
    uint8_t more = 0u;
    /* Items packed per response are capped by the TX budget: everything
     * after the MonitoredItems array (trailing arrays + headers) needs
     * ~40 B, and each packed item costs at most UA_PUBLISH_ITEM_MAX. */
    const uint16_t item_budget =
        (srv->mon_item_cap > 0u &&
         (uint16_t)srv->mon_item_cap * UA_PUBLISH_ITEM_MAX >
             (uint16_t)(UA_TX_BUFFER_SIZE - 128u))
            ? (uint8_t)((UA_TX_BUFFER_SIZE - 128u) / UA_PUBLISH_ITEM_MAX)
            : srv->mon_item_cap;

    if (!ua_tx_pub_prologue(srv, req_id) ||
        !ua_tx_put_nid(srv, UA_NID_PUBLISH_RESPONSE) ||
        !ua_tx_put_response_header(srv, req_handle, 0u) ||
        !ua_tx_put_le32(srv, sub->sub_id) ||
        !ua_tx_put_le32(srv, 0u) ||            /* AvailableSequenceNumbers */
        (more_pos = srv->tx_len,              /* MoreNotifications: back-patched */
         !ua_tx_put(srv, 0x00u)) ||
        !ua_tx_put_le32(srv, keepalive ? (sub->seq_num + 1u) : sub->seq_num) ||
        !ua_tx_put_le32(srv, 0u) ||            /* PublishTime: null */
        !ua_tx_put_le32(srv, 0u) ||
        !ua_tx_put_le32(srv, keepalive ? 0u : 1u)) {  /* NotificationData[] */
        return false;
    }

    if (keepalive == 0u) {
        /* Count the changed items; cap the packed count by the TX budget
         * and flag MoreNotifications when items remain. */
        for (uint8_t j = 0; j < srv->mon_item_cap; j++) {
            const ua_mon_item_t *mi = &srv->mon_items[j];
            if (mi->active == 0u || mi->sub_idx != sub_idx) {
                continue;
            }
            const ua_node_t n = ua_node_read(srv, mi->node_idx);
            if (mi->initial_sent == 0u ||
                srv->var_values[n.vidx] != mi->last_raw ||
                ua_var_qual(srv, n.vidx) != mi->last_qual) {
                if (changed >= item_budget) {
                    more = 1u;
                    break;
                }
                changed++;
            }
        }
        srv->tx_buf[more_pos] = more;   /* back-patch MoreNotifications */
        /* ExtensionObject: DataChangeNotification (811), ByteString body */
        if (!ua_tx_put(srv, 0x01u) || !ua_tx_put(srv, 0x00u) ||
            !ua_tx_put(srv,
                       (uint8_t)(UA_NID_DATA_CHANGE_NOTIFICATION & 0xFFu)) ||
            !ua_tx_put(srv,
                       (uint8_t)(UA_NID_DATA_CHANGE_NOTIFICATION >> 8)) ||
            !ua_tx_put(srv, 0x01u)) {
            return false;
        }
        body_len_pos = srv->tx_len;
        if (!ua_tx_put_le32(srv, 0u)) {        /* body length placeholder */
            return false;
        }
        if (!ua_tx_put_le32(srv, changed)) {   /* MonitoredItems[] */
            return false;
        }
        for (uint8_t j = 0; j < srv->mon_item_cap; j++) {
            ua_mon_item_t *mi = &srv->mon_items[j];
            if (mi->active == 0u || mi->sub_idx != sub_idx) {
                continue;
            }
            const ua_node_t n = ua_node_read(srv, mi->node_idx);
            const uint32_t cur = srv->var_values[n.vidx];
            const uint8_t cur_q = ua_var_qual(srv, n.vidx);
            if (mi->initial_sent != 0u && cur == mi->last_raw &&
                cur_q == mi->last_qual) {
                continue;
            }
            /* mask 0x03 carries a StatusCode when quality is non-Good */
            if (!ua_tx_put_le32(srv, mi->client_handle)) {
                return false;
            }
            if (cur_q != UA_QUAL_GOOD) {
                if (!ua_tx_put(srv, 0x03u) ||
                    !ua_tx_put_variant_raw(srv, n.vtype, cur) ||
                    !ua_tx_put_le32(srv, ua_qual_status(cur_q))) {
                    return false;
                }
            } else {
                if (!ua_tx_put(srv, 0x01u) ||    /* DataValue: Value present */
                    !ua_tx_put_variant_raw(srv, n.vtype, cur)) {
                    return false;
                }
            }
            /* Mark only emitted items as sent — the remainder stays
             * "changed" and is delivered with the next PublishResponse. */
            mi->last_raw = cur;
            mi->last_qual = cur_q;
            mi->initial_sent = 1u;
            if (--changed == 0u) {
                break;   /* budget exhausted: leave the rest for next time */
            }
        }
        if (!ua_tx_put_le32(srv, 0u)) {        /* DiagnosticInfos: empty */
            return false;
        }
        /* Back-patch the ExtensionObject body length. */
        ua_put_le32(srv->tx_buf + body_len_pos,
                    (uint32_t)(srv->tx_len - body_len_pos - 4u));
    }

    if (!ua_tx_put_le32(srv, 0u)) {            /* Results: empty */
        return false;
    }
    if (!ua_tx_put_le32(srv, 0u)) {            /* DiagnosticInfos: empty */
        return false;
    }
    ua_tx_patch_size(srv);
    return true;
}

/* Drive due subscriptions: one PublishResponse per poll pass at most.
 * Called from ua_server_poll() with the TX buffer free. */
static void ua_sub_tick(ua_server_t *srv, uint32_t now) {
    for (uint8_t i = 0; i < UA_MAX_SUBSCRIPTIONS; i++) {
        ua_sub_t *sub = &srv->subs[i];
        uint32_t req_id;
        uint32_t req_handle;
        uint8_t changed = 0u;

        if (sub->active == 0u || sub->enabled == 0u) {
            continue;
        }
        if ((uint32_t)(now - sub->last_pub_ms) < sub->pub_interval_ms) {
            continue;
        }
        sub->last_pub_ms = now;   /* interval consumed */

        for (uint8_t j = 0; j < srv->mon_item_cap; j++) {
            const ua_mon_item_t *mi = &srv->mon_items[j];
            if (mi->active == 0u || mi->sub_idx != i) {
                continue;
            }
            const ua_node_t n = ua_node_read(srv, mi->node_idx);
            if (mi->initial_sent == 0u ||
                srv->var_values[n.vidx] != mi->last_raw ||
                ua_var_qual(srv, n.vidx) != mi->last_qual) {
                changed = 1u;
                break;
            }
        }

        if (changed != 0u) {
            if (!ua_pub_pop(srv, &req_id, &req_handle)) {
                return;
            }
            sub->keep_alive_cnt = 0u;
            sub->seq_num++;
            if (!ua_put_publish_response(srv, i, req_id, req_handle, 0u)) {
                srv->tx_len = 0u;
                return;
            }
        } else {
            sub->keep_alive_cnt++;
            if (sub->keep_alive_cnt < sub->max_keep_alive) {
                continue;
            }
            sub->keep_alive_cnt = 0u;
            if (!ua_pub_pop(srv, &req_id, &req_handle)) {
                return;
            }
            if (!ua_put_publish_response(srv, i, req_id, req_handle, 1u)) {
                srv->tx_len = 0u;
                return;
            }
        }
        break;   /* at most one PublishResponse per poll pass */
    }
}

/* Stage 9.4: with credentials configured, every service except discovery
 * and the session lifecycle requires a successfully activated session.
 * Publish is not chained, so it is identified by its service NodeId. */
static bool ua_service_requires_activation(uint8_t prog_kind,
                                           uint32_t service) {
    if (prog_kind == UA_PROG_KIND_MSG) {
        return service == UA_NID_PUBLISH_REQUEST;
    }
    /* Chained tails: Browse/Read/Write/subscriptions. The ActivateSession
     * tail must still run so it can evaluate the identity token. */
    return prog_kind != UA_PROG_KIND_ACTIVATE;
}

static void ua_msg_respond(ua_server_t *srv, uint8_t prog_kind) {
    const ua_parser_t *p = &srv->parser;
    bool ok;

    if ((srv->auth_user != 0) && (srv->session_activated == 0u) &&
        ua_service_requires_activation(prog_kind, p->slots[2])) {
        ua_send_service_fault(srv, UA_SC_BAD_SESSION_NOT_ACTIVATED);
        return;
    }

    /* PublishRequest: asynchronous. Queue the (RequestId, RequestHandle)
     * pair; the response is produced later by ua_sub_tick(). The
     * SubscriptionAcknowledgements remaining in the body are drained by
     * the SKIP state (no retransmission queue is kept). */
    if (prog_kind == UA_PROG_KIND_MSG &&
        p->slots[2] == UA_NID_PUBLISH_REQUEST) {
        uint8_t nactive = 0u;
        for (uint8_t i = 0; i < UA_MAX_SUBSCRIPTIONS; i++) {
            if (srv->subs[i].active != 0u) {
                nactive++;
            }
        }
        if (nactive == 0u) {
            ua_send_service_fault(srv, UA_SC_BAD_NO_SUBSCRIPTION);
        } else if (srv->pub_count >= UA_PUB_QUEUE_SIZE) {
            ua_send_service_fault(srv, UA_SC_BAD_TOO_MANY_PUBLISH_REQUESTS);
        } else {
            /* enqueue only — do NOT touch tx_buf/tx_len: a response for a
             * previously pipelined request may still be pending, and the
             * PublishResponse itself is produced later by ua_sub_tick()
             * once the TX buffer is free. */
            (void)ua_pub_push(srv, p->slots[1], p->slots[3]);
        }
        return;
    }

    if (!ua_tx_msg_prologue(srv)) {
        srv->tx_len = 0u;
        ua_send_err(srv, UA_SC_BAD_TCP_MESSAGE_TOO_LARGE);
        return;
    }

    if (prog_kind == UA_PROG_KIND_BROWSE) {
        ok = ua_put_browse_body(srv);
    } else if (prog_kind == UA_PROG_KIND_READ) {
        ok = ua_put_read_body(srv);
    } else if (prog_kind == UA_PROG_KIND_WRITE) {
        ok = ua_put_write_body(srv);
    } else if (prog_kind == UA_PROG_KIND_CREATE_SUB) {
        int slot = -1;
        for (uint8_t i = 0; i < UA_MAX_SUBSCRIPTIONS; i++) {
            if (srv->subs[i].active == 0u) {
                slot = (int)i;
                break;
            }
        }
        if (slot < 0) {
            ok = ua_put_service_fault_body(srv,
                                           UA_SC_BAD_TOO_MANY_SUBSCRIPTIONS);
        } else {
            ua_sub_t *sub = &srv->subs[slot];
            s_sub_counter++;
            sub->sub_id = s_sub_counter;
            sub->pub_interval_ms = srv->pub_interval_ms;
            sub->last_pub_ms = 0u;
            sub->seq_num = 0u;
            sub->max_keep_alive = srv->keep_alive_count;
            sub->keep_alive_cnt = 0u;
            sub->active = 1u;
            sub->enabled = 1u;
            ok = ua_put_create_sub_body(srv, sub->sub_id);
        }
    } else if (prog_kind == UA_PROG_KIND_MOD_SUB) {
        if (ua_sub_find(srv, p->slots[4]) < 0) {
            ok = ua_put_service_fault_body(srv,
                                           UA_SC_BAD_SUBSCRIPTION_ID_INVALID);
        } else {
            ok = ua_tx_put_nid(srv, UA_NID_MODIFY_SUBSCRIPTION_RESPONSE) &&
                 ua_tx_put_response_header(srv, p->slots[3], 0u) &&
                 ua_tx_put_u32_as_double(srv, srv->pub_interval_ms) &&
                 ua_tx_put_le32(srv, UA_SUB_LIFETIME_COUNT) &&
                 ua_tx_put_le32(srv, srv->keep_alive_count);
        }
    } else if (prog_kind == UA_PROG_KIND_CREATE_MI) {
        ok = ua_put_create_mi_body(srv);
    } else if (prog_kind == UA_PROG_KIND_DEL_SUBS) {
        ok = ua_put_delete_subs_body(srv);
    } else if (prog_kind == UA_PROG_KIND_DEL_MI) {
        ok = ua_put_delete_mi_body(srv);
    } else if (prog_kind == UA_PROG_KIND_ACTIVATE) {
        srv->session_activated = 0u;
        if (srv->session_active == 0u) {
            ok = ua_put_service_fault_body(srv, UA_SC_BAD_SESSION_ID_INVALID);
        } else if (p->tgt.auth.auth_ok == 0u) {
            ok = ua_put_service_fault_body(srv, UA_SC_BAD_USER_ACCESS_DENIED);
        } else {
            srv->session_activated = 1u;
            ok = ua_put_activate_session_body(srv);
        }
    } else {
        const uint32_t service = p->slots[2];
        if (service == UA_NID_GET_ENDPOINTS_REQUEST) {
            ok = ua_put_get_endpoints_body(srv);
        } else if (service == UA_NID_FIND_SERVERS_REQUEST) {
            ok = ua_put_find_servers_body(srv);
        } else if (service == UA_NID_CREATE_SESSION_REQUEST) {
            s_session_counter++;
            srv->session_id = s_session_counter;
            s_session_token_counter++;
            srv->session_token_id = s_session_token_counter;
            srv->session_active = 1u;
            srv->session_activated = 0u;
            ok = ua_put_create_session_body(srv);
        } else if (service == UA_NID_ACTIVATE_SESSION_REQUEST) {
            if (srv->session_active != 0u) {
                srv->session_activated = 1u;
                ok = ua_put_activate_session_body(srv);
            } else {
                ok = ua_put_service_fault_body(srv,
                                               UA_SC_BAD_SESSION_ID_INVALID);
            }
        } else if (service == UA_NID_CLOSE_SESSION_REQUEST) {
            if (srv->session_active != 0u) {
                srv->session_active = 0u;
                srv->session_activated = 0u;
                ua_subs_clear(srv);   /* subscriptions die with the session */
                ok = ua_put_close_session_body(srv);
            } else {
                ok = ua_put_service_fault_body(srv,
                                               UA_SC_BAD_SESSION_ID_INVALID);
            }
        } else {
            ok = ua_put_service_fault_body(srv,
                                           UA_SC_BAD_SERVICE_UNSUPPORTED);
        }
    }

    if (!ok) {
        /* Response did not fit the 1 KB TX buffer (huge endpoint URL). */
        srv->tx_len = 0u;
        ua_send_err(srv, UA_SC_BAD_TCP_MESSAGE_TOO_LARGE);
        return;
    }
    ua_tx_patch_size(srv);
}

/* ---------------- Frame reception ---------------- */

static void ua_rx_input(ua_server_t *srv, const uint8_t *data, size_t len,
                        const ua_transport_t *io) {
    size_t i = 0;

    while ((i < len) && (srv->closing == 0u)) {

        switch ((ua_rx_state_t)srv->rx_state) {

        case UA_RX_HEADER: {
            while ((srv->header_pos < 8u) && (i < len)) {
                srv->header[srv->header_pos++] = data[i++];
            }
            if (srv->header_pos < 8u) {
                return;
            }

            const uint8_t t0 = srv->header[0];
            const uint8_t t1 = srv->header[1];
            const uint8_t t2 = srv->header[2];
            const bool is_magic =
                ((t0 == (uint8_t)'H') && (t1 == (uint8_t)'E') && (t2 == (uint8_t)'L')) ||
                ((t0 == (uint8_t)'O') && (t1 == (uint8_t)'P') && (t2 == (uint8_t)'N')) ||
                ((t0 == (uint8_t)'M') && (t1 == (uint8_t)'S') && (t2 == (uint8_t)'G')) ||
                ((t0 == (uint8_t)'C') && (t1 == (uint8_t)'L') && (t2 == (uint8_t)'O'));

            if (!is_magic || (srv->header[3] != UA_CHUNK_FINAL)) {
                ua_send_err(srv, UA_SC_BAD_TCP_MESSAGE_TYPE_INVALID);
                return;
            }

            const uint32_t size = ua_le32(srv->header + 4);
            const bool is_short =
                (t0 == (uint8_t)'H') && (t1 == (uint8_t)'E') && (t2 == (uint8_t)'L');
            /* OPN/MSG/CLO carry a 4-byte SecureChannelId field: anything
             * below 12 would underflow body_len = size - 12u. */
            const uint32_t min_size = is_short ? 8u : 12u;
            if (size < min_size) {
                ua_send_err(srv, UA_SC_BAD_DECODING_ERROR);
                return;
            }
            if (size > UA_MAX_MESSAGE_SIZE) {
                ua_send_err(srv, UA_SC_BAD_TCP_MESSAGE_TOO_LARGE);
                return;
            }

            if ((t0 == (uint8_t)'H') && (t1 == (uint8_t)'E') && (t2 == (uint8_t)'L')) {
                /* HEL: 8-byte header, body starts immediately. */
                srv->body_len = size - 8u;
                srv->body_pos = 0u;
                if (srv->body_len < UA_HEL_BODY_FIXED) {
                    ua_send_err(srv, UA_SC_BAD_DECODING_ERROR);
                    return;
                }
                srv->rx_state = (uint8_t)UA_RX_BODY;
            } else {
                /* OPN/MSG/CLO carry a 4-byte SecureChannelId header field
                 * (OPC UA Part 6 §7.1.2.4): collect it before the body. */
                srv->rx_state = (uint8_t)UA_RX_HDR_CID;
            }
            break;
        }

        case UA_RX_HDR_CID: {
            while ((srv->header_pos < 12u) && (i < len)) {
                srv->header[srv->header_pos++] = data[i++];
            }
            if (srv->header_pos < 12u) {
                return;
            }

            const uint8_t t0 = srv->header[0];
            const uint8_t t1 = srv->header[1];
            const uint8_t t2 = srv->header[2];
            const uint32_t size = ua_le32(srv->header + 4);
            const uint32_t channel = ua_le32(srv->header + 8);

            srv->body_len = size - 12u;
            srv->body_pos = 0u;

            if ((t0 == (uint8_t)'C') && (t1 == (uint8_t)'L') && (t2 == (uint8_t)'O')) {
                /* CLO: drain the CloseSecureChannelRequest body (avoids a
                 * TCP RST against the client), then close with no reply. */
                if (!srv->channel_active || channel != srv->channel_id) {
                    ua_send_err(srv, UA_SC_BAD_TCP_SECURE_CHANNEL_UNKNOWN);
                    return;
                }
                if (srv->body_len == 0u) {
                    /* Zero-body CLO: nothing to drain — close at once. */
                    io->close(io->ctx);
                    ua_reset_conn(srv);
                    return;
                }
                srv->pending_close = 1u;
                srv->rx_state = (uint8_t)UA_RX_SKIP;
                break;
            }

            if ((t0 == (uint8_t)'O') && (t1 == (uint8_t)'P') && (t2 == (uint8_t)'N')) {
                /* Renew carries the current channel id; a new channel is
                 * opened with id 0. */
                if (channel != 0u && (!srv->channel_active ||
                                      channel != srv->channel_id)) {
                    ua_send_err(srv, UA_SC_BAD_TCP_SECURE_CHANNEL_UNKNOWN);
                    return;
                }
                ua_parser_init(srv, UA_PROG_KIND_OPN);
                srv->rx_state = (uint8_t)UA_RX_PARSE;
            } else { /* MSG */
                if (!srv->channel_active || channel != srv->channel_id) {
                    ua_send_err(srv, UA_SC_BAD_TCP_SECURE_CHANNEL_UNKNOWN);
                    return;
                }
                ua_parser_init(srv, UA_PROG_KIND_MSG);
                srv->rx_state = (uint8_t)UA_RX_PARSE;
            }
            break;
        }

        case UA_RX_BODY: {
            /* HEL fixed body: 5 x UInt32 + url length (24 bytes) */
            const uint32_t need = UA_HEL_BODY_FIXED - srv->body_pos;
            const uint32_t have = (uint32_t)(len - i);
            const uint32_t take = (have < need) ? have : need;

            memcpy(srv->body_fixed + srv->body_pos, data + i, (size_t)take);
            srv->body_pos += take;
            i += (size_t)take;
            if (srv->body_pos < UA_HEL_BODY_FIXED) {
                return;
            }

            const uint32_t version = ua_le32(srv->body_fixed);
            if (version != 0u) {
                ua_send_err(srv, UA_SC_BAD_PROTOCOL_VERSION_UNSUPPORTED);
                return;
            }

            const uint32_t url_len = ua_le32(srv->body_fixed + 20u);
            if (url_len != (srv->body_len - UA_HEL_BODY_FIXED)) {
                ua_send_err(srv, UA_SC_BAD_DECODING_ERROR);
                return;
            }

            /* Endpoint URL is not needed: stream-drain it. */
            ua_send_ack(srv);
            srv->rx_state = (uint8_t)UA_RX_SKIP;
            break;
        }

        case UA_RX_PARSE: {
            uint32_t remaining = srv->body_len - srv->body_pos;
            const uint32_t have = (uint32_t)(len - i);
            uint32_t take = (have < remaining) ? have : remaining;

            for (;;) {
                while ((take > 0u) && (srv->closing == 0u) &&
                       (srv->parser.done == 0u)) {
                    take--;
                    srv->body_pos++;
                    ua_parse_byte(srv, data[i++]);
                }

                if (srv->closing != 0u) {
                    return;
                }

                if (srv->parser.done == 0u) {
                    break;
                }

                if (srv->parser.prog_kind == UA_PROG_KIND_MSG) {
                    /* Chain to the service-specific tail parser — but only
                     * when request parameters are actually present. An
                     * empty parameter section is answered by the generic
                     * dispatch (ServiceFault), not a decode error. */
                    const uint32_t service = srv->parser.slots[2];
                    if (srv->body_pos < srv->body_len) {
                        if (service == UA_NID_BROWSE_REQUEST) {
                            ua_parser_chain(srv, UA_PROG_KIND_BROWSE);
                            continue;
                        }
                        if (service == UA_NID_READ_REQUEST) {
                            ua_parser_chain(srv, UA_PROG_KIND_READ);
                            continue;
                        }
                        if (service == UA_NID_WRITE_REQUEST) {
                            ua_parser_chain(srv, UA_PROG_KIND_WRITE);
                            continue;
                        }
                        if (service == UA_NID_CREATE_SUBSCRIPTION_REQUEST) {
                            ua_parser_chain(srv, UA_PROG_KIND_CREATE_SUB);
                            continue;
                        }
                        if (service == UA_NID_MODIFY_SUBSCRIPTION_REQUEST) {
                            ua_parser_chain(srv, UA_PROG_KIND_MOD_SUB);
                            continue;
                        }
                        if (service == UA_NID_CREATE_MONITORED_ITEMS_REQUEST) {
                            ua_parser_chain(srv, UA_PROG_KIND_CREATE_MI);
                            continue;
                        }
                        if (service == UA_NID_DELETE_SUBSCRIPTIONS_REQUEST) {
                            ua_parser_chain(srv, UA_PROG_KIND_DEL_SUBS);
                            continue;
                        }
                        if (service == UA_NID_DELETE_MONITORED_ITEMS_REQUEST) {
                            ua_parser_chain(srv, UA_PROG_KIND_DEL_MI);
                            continue;
                        }
                    }
                    /* Stage 9.4: parse the identity token only when
                     * credentials are configured — anonymous mode keeps
                     * the existing fast drain. Chained even for an empty
                     * parameter section so it cannot bypass the check:
                     * the missing fields then fail as BadDecodingError. */
                    if (service == UA_NID_ACTIVATE_SESSION_REQUEST &&
                        srv->auth_user != 0) {
                        ua_parser_chain(srv, UA_PROG_KIND_ACTIVATE);
                        continue;
                    }
                }

                if (srv->parser.prog_kind == UA_PROG_KIND_OPN) {
                    ua_opn_complete(srv);
                } else {
                    ua_msg_respond(srv, srv->parser.prog_kind);
                }
                /* Flush the response before parsing the next pipelined
                 * frame: two requests in one TCP segment must each get
                 * their own response (the TX buffer is single-slot). */
                ua_tx_flush(srv, io);
                srv->rx_state = (uint8_t)UA_RX_SKIP;
                break;
            }

            if ((srv->rx_state == (uint8_t)UA_RX_PARSE) &&
                (srv->body_pos >= srv->body_len)) {
                /* Body exhausted before the program completed. */
                ua_send_err(srv, UA_SC_BAD_DECODING_ERROR);
                return;
            }
            break;
        }

        case UA_RX_SKIP: {
            const uint32_t remaining = srv->body_len - srv->body_pos;
            const uint32_t have = (uint32_t)(len - i);
            const uint32_t take = (have < remaining) ? have : remaining;

            srv->body_pos += take;
            i += (size_t)take;
            if (srv->body_pos >= srv->body_len) {
                if (srv->pending_close != 0u) {
                    io->close(io->ctx);
                    ua_reset_conn(srv);
                    return;
                }
                srv->rx_state = (uint8_t)UA_RX_HEADER;
                srv->header_pos = 0u;
            }
            break;
        }

        default:
            ua_send_err(srv, UA_SC_BAD_DECODING_ERROR);
            return;
        }
    }
}

/* ---------------- Public API ---------------- */

/* Seed the live value table from the active address space (defaults
 * per builtin type). Storage must be configured. */
static void ua_seed_values(ua_server_t *srv) {
    if (srv->var_values == 0) {
        return;
    }
    memset(srv->var_values, 0,
           sizeof(srv->var_values[0]) * srv->var_count);
    if (srv->nodes != ua_default_nodes) {
        return;
    }
    for (uint8_t i = 0; i < srv->node_count; i++) {
        const ua_node_t n = ua_node_read(srv, i);
        /* Non-tree metadata nodes (parent 0xFF) are not live variables:
         * their values are constants managed by the server. */
        if (n.parent == 0xFF || n.vtype == UA_VT_NONE) {
            continue;
        }
        /* Guard: a user table must not index past the value table. */
        if (n.vidx >= srv->var_count) {
            continue;
        }
        uint32_t raw = 0u;
        switch (n.vtype) {
        case UA_VT_BOOL:   raw = 1u;                        break;
        case UA_VT_INT16:  raw = (uint32_t)(int32_t)-42;    break;
        case UA_VT_INT32:  raw = 123456u;                   break;
        case UA_VT_UINT32: raw = 4000000000u;               break;
        case UA_VT_FLOAT:  raw = 0x4048F5C3u;               /* 3.14f */
                           break;
        default:           raw = 0u;                        break;
        }
        srv->var_values[n.vidx] = raw;
    }
}

void ua_server_init(ua_server_t *srv) {
    memset(srv, 0, sizeof(*srv));
    /* Default address space (Stage 9: replaceable via
     * ua_server_set_address_space()). */
    srv->nodes = ua_default_nodes;
    srv->node_count = UA_DEFAULT_NODE_COUNT;
    srv->pub_interval_ms = UA_SUB_PUB_INTERVAL_MS;
    srv->idle_timeout_ms = UA_IDLE_TIMEOUT_MS;
    srv->keep_alive_count = UA_SUB_KEEPALIVE_COUNT;
    memset(srv->default_mon_items, 0, sizeof(srv->default_mon_items));
    srv->mon_items = srv->default_mon_items;
    srv->mon_item_cap = UA_DEFAULT_MON_ITEMS;
    ua_reset_conn(srv);
    /* Live-variable storage is sketch-supplied (Stage 9.3):
     * ua_server_set_variable_storage() activates it and seeds defaults. */
}

void ua_server_set_endpoint(ua_server_t *srv, const char *url) {
    srv->endpoint_url = url;
}

/* ---- Stage 9: library configuration & introspection ---------------- */

void ua_server_set_identity(ua_server_t *srv, const char *app_uri,
                            const char *app_name) {
    srv->app_uri = app_uri;
    srv->app_name = app_name;
}

void ua_server_set_address_space(ua_server_t *srv, const ua_node_t *nodes,
                                 uint8_t node_count) {
    if (node_count > UA_MAX_NODES) {
        node_count = UA_MAX_NODES;
    }
    srv->nodes = nodes;
    srv->node_count = node_count;
    /* Re-seed the live value table for the new address space and clear
     * per-variable state (quality codes refer to the old table). */
    if (srv->var_quality != 0) {
        memset(srv->var_quality, 0,
               sizeof(srv->var_quality[0]) * srv->var_count);
    }
    ua_seed_values(srv);
}

/* Stage 9.3: attach sketch-owned variable storage (values + quality).
 * Both arrays are zero-initialized, then defaults for the active
 * address space are seeded. */
void ua_server_set_variable_storage(ua_server_t *srv,
                                    uint32_t *values,
                                    uint8_t *quality,
                                    uint8_t count) {
    srv->var_values = values;
    srv->var_quality = quality;
    srv->var_count = count;
    if (values != 0 && count != 0u) {
        memset(values, 0, sizeof(values[0]) * count);
    }
    if (quality != 0 && count != 0u) {
        memset(quality, 0, sizeof(quality[0]) * count);
    }
    ua_seed_values(srv);
}

void ua_server_set_write_cb(ua_server_t *srv, ua_write_cb_t cb, void *ctx) {
    srv->on_write = cb;
    srv->on_write_ctx = ctx;
}

void ua_server_set_quality(ua_server_t *srv, uint8_t vidx, uint8_t qual) {
    if (srv->var_quality != 0 && vidx < srv->var_count &&
        qual <= UA_QUAL_BAD_SENSOR_FAILURE) {
        srv->var_quality[vidx] = qual;
    }
}

bool ua_server_is_connected(const ua_server_t *srv) {
    return srv->state == UA_CONN_CONNECTED;
}

bool ua_server_has_session(const ua_server_t *srv) {
    return srv->session_active != 0u;
}

uint8_t ua_server_active_subs(const ua_server_t *srv) {
    uint8_t n = 0u;
    for (uint8_t i = 0; i < UA_MAX_SUBSCRIPTIONS; i++) {
        if (srv->subs[i].active != 0u) {
            n++;
        }
    }
    return n;
}

void ua_server_disconnect(ua_server_t *srv) {
    if (srv->state == UA_CONN_CONNECTED) {
        srv->closing = 1u;
    }
}

/* ---- Stage 9.1: configurable publishing interval ------------------- */

void ua_server_set_publish_interval(ua_server_t *srv, uint32_t ms) {
    if (ms < 50u) {
        ms = 50u;
    }
    srv->pub_interval_ms = ms;
    for (uint8_t i = 0; i < UA_MAX_SUBSCRIPTIONS; i++) {
        if (srv->subs[i].active != 0u) {
            srv->subs[i].pub_interval_ms = ms;
        }
    }
}

uint32_t ua_server_get_publish_interval(const ua_server_t *srv) {
    return srv->pub_interval_ms;
}

/* Stage 9.3: attach sketch-owned monitored-item storage. A NULL array
 * or zero capacity restores the built-in 8-slot fallback. */
void ua_server_set_monitored_item_storage(ua_server_t *srv,
                                          ua_mon_item_t *items,
                                          uint8_t capacity) {
    if (items != 0 && capacity > 0u) {
        memset(items, 0, (size_t)capacity * sizeof(ua_mon_item_t));
        srv->mon_items = items;
        srv->mon_item_cap = capacity;
    } else {
        memset(srv->default_mon_items, 0, sizeof(srv->default_mon_items));
        srv->mon_items = srv->default_mon_items;
        srv->mon_item_cap = UA_DEFAULT_MON_ITEMS;
    }
}

/* Stage 9.4: require username/password on ActivateSession.
 * NULL username (the default) keeps anonymous-only mode. */
void ua_server_set_credentials(ua_server_t *srv,
                               const char *username,
                               const char *password) {
    srv->auth_user = username;
    srv->auth_pass = password;
}

/* ---- Stage 9.2: timeout, keep-alive & error diagnostics ------------ */

void ua_server_set_idle_timeout(ua_server_t *srv, uint32_t ms) {
    if (ms < 10000u) {
        ms = 10000u;
    }
    srv->idle_timeout_ms = ms;
}

uint32_t ua_server_get_idle_timeout(const ua_server_t *srv) {
    return srv->idle_timeout_ms;
}

void ua_server_set_keep_alive_count(ua_server_t *srv, uint16_t count) {
    if (count == 0u) {
        count = 1u;
    }
    srv->keep_alive_count = count;
    for (uint8_t i = 0; i < UA_MAX_SUBSCRIPTIONS; i++) {
        if (srv->subs[i].active != 0u) {
            srv->subs[i].max_keep_alive = count;
        }
    }
}

uint16_t ua_server_get_keep_alive_count(const ua_server_t *srv) {
    return srv->keep_alive_count;
}

uint32_t ua_server_last_error(const ua_server_t *srv) {
    return srv->last_error;
}

void ua_server_clear_last_error(ua_server_t *srv) {
    srv->last_error = 0u;
}

void ua_server_poll(ua_server_t *srv, const ua_transport_t *io) {
    if (!io->connected(io->ctx)) {
        if (srv->state != UA_CONN_IDLE) {
            io->close(io->ctx);
            ua_reset_conn(srv);
        }
        return;
    }

    if (srv->state == UA_CONN_IDLE) {
        ua_reset_conn(srv);
        srv->state = UA_CONN_CONNECTED;
        srv->last_activity_ms = io->millis_now(io->ctx);
    }

    /* 1. Push any pending response bytes out first. */
    ua_tx_flush(srv, io);

    /* 2. Strict socket cleanup: close once ERR/CLO is fully flushed. */
    if (srv->closing != 0u) {
        if (srv->tx_pos >= srv->tx_len) {
            io->close(io->ctx);
            ua_reset_conn(srv);
        }
        return;
    }

    /* 3. Idle timeout (connection health, no W5500-only linkStatus). */
    const uint32_t now = io->millis_now(io->ctx);
    if ((uint32_t)(now - srv->last_activity_ms) > srv->idle_timeout_ms) {
        io->close(io->ctx);
        ua_reset_conn(srv);
        return;
    }

    /* 4. Stream incoming bytes through the framing state machine. */
    int avail = io->available(io->ctx);
    if (avail > 0) {
        if (avail > (int)UA_RX_SCRATCH_SIZE) {
            avail = (int)UA_RX_SCRATCH_SIZE;
        }
        const int n = io->read(io->ctx, srv->rx_scratch, (size_t)avail);
        if (n > 0) {
            srv->last_activity_ms = io->millis_now(io->ctx);
            ua_rx_input(srv, srv->rx_scratch, (size_t)n, io);
        }
    }

    /* Flush responses produced by this pass for lower latency. */
    ua_tx_flush(srv, io);

    /* 5. Drive asynchronous subscription notifications (Stage 8): only
     * when the TX buffer is free, the connection is healthy, and at
     * least one PublishRequest is queued. */
    if (srv->tx_len == 0u && srv->closing == 0u && srv->pub_count > 0u) {
        ua_sub_tick(srv, now);
        ua_tx_flush(srv, io);
    }
}
