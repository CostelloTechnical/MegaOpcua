#ifndef OPCUA_PLATFORM_H
#define OPCUA_PLATFORM_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __AVR__
 #include <avr/pgmspace.h>
 #define UA_PROGMEM            PROGMEM
 #define UA_PGM_READ_BYTE(p)   pgm_read_byte(p)
 #define UA_PGM_READ_WORD(p)   pgm_read_word(p)
 #define UA_PGM_READ_DWORD(p)  pgm_read_dword(p)
 #define UA_PGM_READ_PTR(p)    ((const void*)pgm_read_ptr(p))
#else
 #define UA_PROGMEM
 #define UA_PGM_READ_BYTE(p)   (*(const uint8_t*)(p))
 #define UA_PGM_READ_WORD(p)   (*(const uint16_t*)(p))
 #define UA_PGM_READ_DWORD(p)  (*(const uint32_t*)(p))
 #define UA_PGM_READ_PTR(p)    (*(const void* const*)(p))
#endif

/* Static buffer sizing (W5100 2 KB socket baseline).
 * Each size can be overridden via compiler flags
 * (-DUA_RX_SCRATCH_SIZE=512) or a pre-include config header. */
#ifndef UA_RX_SCRATCH_SIZE
#define UA_RX_SCRATCH_SIZE  256U
#endif
#ifndef UA_TX_BUFFER_SIZE
#define UA_TX_BUFFER_SIZE   1024U
#endif

/* HEL fixed body: 5 x UInt32 + string length (OPC UA Part 6) */
#define UA_HEL_BODY_FIXED   24U

#endif /* OPCUA_PLATFORM_H */
