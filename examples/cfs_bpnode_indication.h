#ifndef CFS_BPNODE_INDICATION_H
#define CFS_BPNODE_INDICATION_H
#include "cfe.h"

/** Mission software bus telemetry MID for CCSDS 734.20-O-1 §3.3.2.
 * Override at build time if the mission assigns another application topic. */
#ifndef RUST_BPNODE_SEND_IND_MID
#define RUST_BPNODE_SEND_IND_MID 0x09F3
#endif

/** BPv7 identity assigned to an unfragmented ADU after durable admission. */
typedef struct
{
    uint64 SourceNode;       /**< Packed IPN allocator and node number. */
    uint64 SourceService;    /**< Service number in the source EID. */
    uint64 CreationTimeMs;   /**< Milliseconds since the BP epoch. */
    uint64 Sequence;         /**< Sequence component of the creation timestamp. */
} RustBpNode_BundleIdentity_t;

/** Correlate a send indication with the sending application's Software Bus packet. */
typedef struct
{
    CFE_MSG_TelemetryHeader_t Header;
    RustBpNode_BundleIdentity_t Bundle;
    uint32 RequestMid;
    uint32 RequestSequence;
} RustBpNode_SendIndication_t;
#endif
