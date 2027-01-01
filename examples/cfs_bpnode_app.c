#include "bplib_cla.h"
#include <stddef.h>
/* Keep mission packet types and cFE Software Bus calls on the C side of the ABI. */
#include "cfe.h"
#include "cfs_bpnode_route.h"
#include "cfs_bpnode_indication.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include "bpnode_msg.h"
#include "bpnode_msgids.h"
#include "bpnode_fcncodes.h"
#ifdef RUST_BPNODE_SMOKE
/* Runtime smoke route uses IPN allocator 7, node 63. */
#define SMOKE_UPDATED_ALTERNATE ((UINT64_C(7) << 32) | UINT64_C(63))
#include <stdio.h>
#include "cfe_tbl_msg.h"
#include "cfe_tbl_msgids.h"
#include "cfe_tbl_fcncodes.h"
#endif

/* Install the contact settings used by the Rust workers. */
extern void RustBpNode_SetContacts(uint32 mask);
/* Load the forwarding table before routing starts. */
extern uint32 RustBpNode_LoadRoutes(void);
/* Resolve the destination for the requested contact. */
extern uint64 RustBpNode_ContactDestination(uint32 contact, uint32 item, uint64 legacy);
static uint32 ProvisionedContacts;
/* Install the validated transmission schedule. */
extern void RustBpNode_SetSchedule(uint64 primary_start, uint64 primary_end,
                                   uint64 alternate_start, uint64 alternate_end);
#ifdef RUST_BPNODE_CONTACT_SMOKE
/* Read the current time in DTN epoch units. */
extern uint64 RustBpNode_DtnNow(void);
#endif
/* Start forwarding after contacts and storage are configured. */
extern bool RustBpNode_StartEgress(void);
/* Resolve the packet service for the selected contact. */
extern bool RustBpNode_PacketRoute(uint64 local, uint64 destination);
/* Advance the persistent restart discriminator before issuing identifiers. */
extern uint32 RustBpNode_AdvanceBootEra(void);
/* Stop outbound workers before releasing their state. */
extern void RustBpNode_StopEgress(void);
/* Read the forwarded bundle counter. */
extern uint32 RustBpNode_Forwarded(void);
/* Read the received bundle counter. */
extern uint32 RustBpNode_Received(void);
/* Read the bundle deletion counter. */
extern uint64 RustBpNode_Deletions(void);
/* Reset the selected node counter. */
extern void RustBpNode_ResetCounter(uint32 counter);
/* Request cleanup of the node's stored records. */
extern void RustBpNode_CleanStorage(void);
/* Read the encoded transfer limit for TCPCL. */
extern uint32 RustBpNode_TcpclBundleLimit(void);
/* Apply a new TCPCL transfer limit before reception. */
extern bool RustBpNode_SetTcpclBundleLimit(uint32 limit);
/* Transfer storage utilization across the C and Rust boundary. */
typedef struct
{
    int64 DatabaseKb;
    int64 BundleKb;
    uint32 BundleCount;
} RustBpNode_StorageUsage_t;
/* Fill the caller's storage utilization snapshot. */
extern RustBpNode_StorageUsage_t RustBpNode_StorageUsage(void);
/* Return transfer counters to the cFS telemetry adapter. */
typedef struct
{
    uint64 Bits;
    uint64 Count;
} RustBpNode_TransferTotals_t;
/* Collect outbound totals for the telemetry interval. */
extern RustBpNode_TransferTotals_t RustBpNode_TakeEgressTotals(void);
/* Collect accepted inbound totals for the telemetry interval. */
extern RustBpNode_TransferTotals_t RustBpNode_TakeIngressTotals(void);
/* Collect rejected inbound totals for the telemetry interval. */
extern RustBpNode_TransferTotals_t RustBpNode_TakeRejectedIngressTotals(void);
/* Submit a cFS request to the Rust node. */
extern bool RustBpNode_Dispatch(uint32 command);
/* Read the current node directives. */
extern uint64 RustBpNode_Directives(void);
/* Retrieve the identifier used to match a response. */
extern int64 RustBpNode_Correlation(bool valid, int64 host_ms, int64 monotonic_ms,
                                    int64 epoch_year, int64 epoch_day, int64 epoch_time_ms);

#ifdef RUST_BPNODE_ADU_MID
/* Submit a bundle to the node's admission policy. */
extern bool RustBpNode_Admit(const uint8 *data, size_t len, uint64 source, uint64 dest);
/* Submit a bundle together with its associated identity. */
extern bool RustBpNode_AdmitWithIdentity(const uint8 *data, size_t len, uint64 source, uint64 dest,
                                         RustBpNode_BundleIdentity_t *identity);

/** Notify subscribers after the Rust queue has durably accepted the request.
 * Bus failure is reported separately because retrying admission would create
 * a second bundle for an already accepted request. */
static void PublishSendIndication(const CFE_MSG_Message_t *request, CFE_SB_MsgId_t mid,
                                  const RustBpNode_BundleIdentity_t *identity)
{
    RustBpNode_SendIndication_t packet = {0};
    CFE_MSG_SequenceCount_t sequence;
    if (CFE_MSG_Init(&packet.Header.Msg, CFE_SB_ValueToMsgId(RUST_BPNODE_SEND_IND_MID), sizeof(packet)) == CFE_SUCCESS &&
        CFE_MSG_GetSequenceCount(request, &sequence) == CFE_SUCCESS)
    {
        packet.Bundle = *identity;
        packet.RequestMid = CFE_SB_MsgIdToValue(mid);
        packet.RequestSequence = sequence;
        CFE_SB_TimeStampMsg(&packet.Header.Msg);
        if (CFE_SB_TransmitMsg(&packet.Header.Msg, true) == CFE_SUCCESS)
        {
            return;
        }
    }
    CFE_ES_WriteToSysLog("RUST_BPNODE: failed to publish send indication for BP sequence %llu\n",
                         (unsigned long long)identity->Sequence);
}

#endif

#ifdef RUST_BPNODE_DELIVERY_MID
/* Start reception after the local policy is installed. */
extern bool RustBpNode_StartIngress(void);
/* Stop the receiving workers before shutdown. */
extern void RustBpNode_StopIngress(void);
/* Transfer application data to the local consumer. */
extern int32 RustBpNode_Deliver(uint64 node, int32 (*publish)(const uint8 *, size_t));

/** Publish only complete Software Bus packets with the configured delivery message ID. */
static int32 PublishAdu(const uint8 *data, size_t length)
{
    /* The bus buffer type is a header view. Supply aligned backing storage for
     * the full mission packet. Only the BPNode application task calls here. */
    static union
    {
        CFE_SB_Buffer_t Header;
        uint8 Bytes[CFE_MISSION_SB_MAX_SB_MSG_SIZE];
    } buffer;
    CFE_MSG_Size_t size;
    CFE_SB_MsgId_t mid;
    if (length < sizeof(CFE_MSG_Message_t) || length > sizeof(buffer.Bytes))
    {
        return -1;
    }
    memcpy(&buffer, data, length);
    if (CFE_MSG_GetSize(&buffer.Header.Msg, &size) != CFE_SUCCESS || size != length ||
        CFE_MSG_GetMsgId(&buffer.Header.Msg, &mid) != CFE_SUCCESS ||
        !CFE_SB_MsgId_Equal(mid, CFE_SB_ValueToMsgId(RUST_BPNODE_DELIVERY_MID)))
    {
        return -1;
    }
    return CFE_SB_TransmitMsg(&buffer.Header.Msg, false) == CFE_SUCCESS ? (int32)length : 0;
}
#endif

#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
/** Reject unassigned IPN nodes and route updates that strand a protected
 * packet endpoint after it has accepted custody for local delivery. */
static int32 ValidateRoute(void *data)
{
    const RustBpNode_Route_t *route = data;
#ifdef RUST_BPNODE_ALT_ADU_MID
    if (route->AlternateDestinationNode == 0)
    {
        return -1;
    }
#endif
    return route->LocalNode != 0 && route->DestinationNode != 0 &&
           RustBpNode_PacketRoute(route->LocalNode, route->DestinationNode) ? CFE_SUCCESS : -1;
}

/** Load a mission table file when configured, otherwise use the build defaults. */
static CFE_Status_t LoadStartupRoute(CFE_TBL_Handle_t table, const RustBpNode_Route_t *defaults)
{
    const char *path = getenv("RUST_BPNODE_ROUTE_FILE");
    if (path != NULL && path[0] != '\0')
    {
        return CFE_TBL_Load(table, CFE_TBL_SRC_FILE, path);
    }
    return CFE_TBL_Load(table, CFE_TBL_SRC_ADDRESS, defaults);
}

/** Copy the active route and release the table buffer before using it. */
static CFE_Status_t ReadRoute(CFE_TBL_Handle_t table, RustBpNode_Route_t *route)
{
    void *data = NULL;
    CFE_Status_t status = CFE_TBL_GetAddress(&data, table);
    if (status == CFE_SUCCESS || status == CFE_TBL_INFO_UPDATED)
    {
        *route = *(const RustBpNode_Route_t *)data;
        status = CFE_TBL_ReleaseAddress(table);
        if (status == CFE_SUCCESS &&
            !RustBpNode_PacketRoute(route->LocalNode, route->DestinationNode))
        {
            return -1;
        }
        return status;
    }
    return status;
}
#endif

#if defined(RUST_BPNODE_SMOKE) && defined(RUST_BPNODE_DELIVERY_MID) && defined(RUST_BPNODE_ADU_MID)
/* Hold the delivery worker inputs for the local test. */
typedef struct
{
    CFE_MSG_CommandHeader_t Header;
#ifdef RUST_BPNODE_CONTACT_SMOKE
    uint8 Payload[1100];
#endif
} DeliveryFixture;

/** Build the exact inbound packet expected by the smoke subscriber. */
static bool BuildDeliveryFixture(DeliveryFixture *adu)
{
    if (CFE_MSG_Init(&adu->Header.Msg, CFE_SB_ValueToMsgId(RUST_BPNODE_DELIVERY_MID), sizeof(*adu)) != CFE_SUCCESS ||
        CFE_MSG_SetFcnCode(&adu->Header.Msg, 17) != CFE_SUCCESS)
    {
        return false;
    }
#ifdef RUST_BPNODE_CONTACT_SMOKE
    for (size_t i = 0; i < sizeof(adu->Payload); ++i)
    {
        adu->Payload[i] = (uint8)i;
    }
#endif
    return true;
}

/** Exercise table replacement before seeding a bundle addressed to the new local node. */
static bool SeedDeliveryFixture(const CFE_MSG_Message_t *message, CFE_TBL_Handle_t table, RustBpNode_Route_t *route)
{
    CFE_MSG_FcnCode_t code;
    DeliveryFixture adu = {0};
    const RustBpNode_Route_t before = *route;
    const RustBpNode_Route_t invalid = {0, 78, before.AlternateDestinationNode};
    const RustBpNode_Route_t replacement = {77, 78, before.AlternateDestinationNode};
    if (CFE_MSG_GetFcnCode(message, &code) != CFE_SUCCESS || code != 126)
    {
        return false;
    }
    if (getenv("RUST_BPNODE_ROUTE_FILE") != NULL &&
        (before.LocalNode != 61 || before.DestinationNode != 62 || before.AlternateDestinationNode != SMOKE_UPDATED_ALTERNATE))
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: commanded route file was not activated\n");
        return true;
    }
    if (CFE_TBL_Load(table, CFE_TBL_SRC_ADDRESS, &invalid) == CFE_SUCCESS ||
        ReadRoute(table, route) != CFE_SUCCESS ||
        route->LocalNode != before.LocalNode || route->DestinationNode != before.DestinationNode ||
        CFE_TBL_Load(table, CFE_TBL_SRC_ADDRESS, &replacement) != CFE_SUCCESS ||
        ReadRoute(table, route) != CFE_SUCCESS ||
        route->LocalNode != replacement.LocalNode || route->DestinationNode != replacement.DestinationNode)
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: route table smoke failed\n");
        return true;
    }
    CFE_ES_WriteToSysLog("RUST_BPNODE: route table smoke passed\n");
    if (!BuildDeliveryFixture(&adu) ||
        !RustBpNode_Admit((const uint8 *)&adu, sizeof(adu), route->DestinationNode, route->LocalNode))
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: delivery fixture admission failed\n");
    }
    return true;
}
#endif

/* The two native outbound routes start provisioned. The table controls which
 * routes may transmit and operator commands independently gate each route. */
typedef enum {
    CONTACT_TORN_DOWN = BPLIB_CLA_TORNDOWN,
    CONTACT_SETUP = BPLIB_CLA_SETUP,
    CONTACT_STARTED = BPLIB_CLA_STARTED,
    CONTACT_STOPPED = BPLIB_CLA_STOPPED
} ContactState;

/* Apply a contact state change to the runtime. */
static bool ChangeContact(ContactState states[32], uint32 id, CFE_MSG_FcnCode_t code)
{
    if (id >= 32 || !(ProvisionedContacts & ((uint32)1 << id)))
    {
        return false;
    }
    ContactState state = states[id];
    switch (code)
    {
        case BPNODE_CONTACT_SETUP_CC:
            if (state != CONTACT_TORN_DOWN && state != CONTACT_SETUP) return false;
            states[id] = CONTACT_SETUP;
            return true;
        case BPNODE_CONTACT_START_CC:
            if (state == CONTACT_TORN_DOWN) return false;
            states[id] = CONTACT_STARTED;
            return true;
        case BPNODE_CONTACT_STOP_CC:
            if (state != CONTACT_STARTED && state != CONTACT_STOPPED) return false;
            states[id] = CONTACT_STOPPED;
            return true;
        case BPNODE_CONTACT_TEARDOWN_CC:
            if (state == CONTACT_STARTED) return false;
            states[id] = CONTACT_TORN_DOWN;
            return true;
        default:
            return false;
    }
}

/** Intersect operator contact state with the active Contacts table. */
static uint32 EffectiveContacts(uint32 configured, const ContactState states[32])
{
    uint32 started = 0;
    for (uint32 id = 0; id < 32; ++id)
    {
        if (states[id] == CONTACT_STARTED) started |= (uint32)1 << id;
    }
    return configured & started & ProvisionedContacts;
}

/** Map a validated mission packet to the Rust command interface. */
static uint32 Classify(const CFE_MSG_Message_t *message)
{
    CFE_MSG_FcnCode_t code;
    CFE_MSG_Size_t size;
    if (CFE_MSG_GetFcnCode(message, &code) != CFE_SUCCESS ||
        CFE_MSG_GetSize(message, &size) != CFE_SUCCESS)
    {
        return 3;
    }
    switch (code)
    {
        case BPNODE_NOOP_CC:
            return size == sizeof(BPNode_NoopCmd_t) ? 0 : 3;
        case BPNODE_RESET_ALL_COUNTERS_CC:
            return size == sizeof(BPNode_ResetAllCountersCmd_t) ? 1 : 3;
        case BPNODE_SEND_NODE_MIB_COUNTERS_HK_CC:
            return size == sizeof(BPNode_SendNodeMibCountersHkCmd_t) ? 2 : 3;
        case BPNODE_RESET_BUNDLE_COUNTERS_CC:
            return size == sizeof(BPNode_ResetBundleCountersCmd_t) ? 4 : 3;
        case BPNODE_RESET_COUNTER_CC:
            return size == sizeof(BPNode_ResetCounterCmd_t) ? 5 : 3;
        case BPNODE_VERIFY_BUNDLE_STORAGE_CC:
            return size == sizeof(BPNode_VerifyBundleStorageCmd_t) ? 6 : 3;
        case BPNODE_INIT_BUNDLE_STORAGE_CC:
            return size == sizeof(BPNode_InitBundleStorageCmd_t) ? 6 : 3;
        case BPNODE_VERIFY_BUNDLE_METADATA_CC:
            return size == sizeof(BPNode_VerifyBundleMetadataCmd_t) ? 6 : 3;
        case BPNODE_REBUILD_BUNDLE_METADATA_CC:
            return size == sizeof(BPNode_RebuildBundleMetadataCmd_t) ? 6 : 3;
        case BPNODE_CLEAR_VOLATILE_CC:
            return size == sizeof(BPNode_ClearVolatileCmd_t) ? 6 : 3;
        case BPNODE_RELOAD_SAVED_DATA_CC:
            return size == sizeof(BPNode_ReloadSavedDataCmd_t) ? 6 : 3;
        case BPNODE_ADD_LATENCY_CC:
            return size == sizeof(BPNode_AddLatencyCmd_t) ? 6 : 3;
        case BPNODE_REMOVE_LATENCY_CC:
            return size == sizeof(BPNode_RemoveLatencyCmd_t) ? 6 : 3;
        case BPNODE_PERFORM_SELF_TEST_CC:
            return size == sizeof(BPNode_PerformSelfTestCmd_t) ? 6 : 3;
        case BPNODE_ADD_AUTH_SOURCES_CC:
            return size == sizeof(BPNode_AddAuthSourcesCmd_t) ? 6 : 3;
        case BPNODE_REMOVE_AUTH_SOURCES_CC:
            return size == sizeof(BPNode_RemoveAuthSourcesCmd_t) ? 6 : 3;
        case BPNODE_ADD_AUTH_CUSTODY_SOURCES_CC:
            return size == sizeof(BPNode_AddAuthCustodySourcesCmd_t) ? 6 : 3;
        case BPNODE_REMOVE_AUTH_CUSTODY_SOURCES_CC:
            return size == sizeof(BPNode_RemoveAuthCustodySourcesCmd_t) ? 6 : 3;
        case BPNODE_ADD_AUTH_CUSTODIANS_CC:
            return size == sizeof(BPNode_AddAuthCustodiansCmd_t) ? 6 : 3;
        case BPNODE_REMOVE_AUTH_CUSTODIANS_CC:
            return size == sizeof(BPNode_RemoveAuthCustodiansCmd_t) ? 6 : 3;
        case BPNODE_ADD_AUTH_REPORT_TO_EID_CC:
            return size == sizeof(BPNode_AddAuthReportToEidCmd_t) ? 6 : 3;
        case BPNODE_REMOVE_AUTH_REPORT_TO_EID_CC:
            return size == sizeof(BPNode_RemoveAuthReportToEidCmd_t) ? 6 : 3;
        case BPNODE_CONTACT_SETUP_CC:
            return size == sizeof(BPNode_ContactSetupCmd_t) ? 7 : 3;
        case BPNODE_CONTACT_START_CC:
            return size == sizeof(BPNode_ContactStartCmd_t) ? 7 : 3;
        case BPNODE_CONTACT_STOP_CC:
            return size == sizeof(BPNode_ContactStopCmd_t) ? 7 : 3;
        case BPNODE_CONTACT_TEARDOWN_CC:
            return size == sizeof(BPNode_ContactTeardownCmd_t) ? 7 : 3;
        case BPNODE_SEND_CHANNEL_CONTACT_STAT_HK_CC:
            return size == sizeof(BPNode_SendChannelContactStatHkCmd_t) ? 8 : 3;
        case BPNODE_REMOVE_MIB_ARRAY_KEY_CC:
            return size == sizeof(BPNode_RemoveMibArrayKeyCmd_t) ? 6 : 3;
        case BPNODE_ADD_STORAGE_ALLOCATION_CC:
            return size == sizeof(BPNode_AddStorageAllocationCmd_t) ? 6 : 3;
        case BPNODE_REMOVE_STORAGE_ALLOCATION_CC:
            return size == sizeof(BPNode_RemoveStorageAllocationCmd_t) ? 6 : 3;
        case BPNODE_RESET_ERROR_COUNTERS_CC:
            return size == sizeof(BPNode_ResetErrorCountersCmd_t) ? 9 : 3;
        case BPNODE_CLEAN_STORAGE_CC:
            return size == sizeof(BPNode_CleanStorageCmd_t) ? 10 : 3;
        case BPNODE_SEND_STORAGE_HK_CC:
            return size == sizeof(BPNode_SendStorageHkCmd_t) ? 11 : 3;
        case BPNODE_SEND_NODE_MIB_CONFIG_HK_CC:
            return size == sizeof(BPNode_SendNodeMibConfigHkCmd_t) ? 12 : 3;
        case BPNODE_SET_MIB_ITEM_CC:
            return size == sizeof(BPNode_SetMibItemCmd_t) ? 13 : 3;
        case BPNODE_SEND_NODE_MIB_REPORTS_HK_CC:
            return size == sizeof(BPNode_SendNodeMibReportsHkCmd_t) ? 14 : 3;
        default:
            return 3;
    }
}

#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
/** Keep node housekeeping totals within the mission counter width. */
static void IncrementNodeCounter(uint32 *counter)
{
    if (*counter != UINT32_MAX)
    {
        ++*counter;
    }
}

#endif

/** Reset an implemented node counter using the mission's counter identifiers. */
static void ResetCounter(const CFE_SB_Buffer_t *buffer, uint32 *nodeCounters)
{
    const BPNode_ResetCounterCmd_t *command = (const BPNode_ResetCounterCmd_t *)buffer;
    if (command->Payload.MibArrayIndex == BPLIB_AS_NODE_CNTR_INDICATOR)
    {
        switch (command->Payload.Counter)
        {
            case BUNDLE_AGENT_ACCEPTED_DIRECTIVE_COUNT:
                RustBpNode_ResetCounter(0);
                return;
            case BUNDLE_AGENT_REJECTED_DIRECTIVE_COUNT:
                RustBpNode_ResetCounter(1);
                return;
            case BUNDLE_COUNT_RECEIVED:
                RustBpNode_ResetCounter(6);
                return;
            case BUNDLE_COUNT_FORWARDED:
                RustBpNode_ResetCounter(2);
                return;
            case BUNDLE_COUNT_DELETED:
                RustBpNode_ResetCounter(4);
                return;
            case BUNDLE_COUNT_DELETED_EXPIRED:
                RustBpNode_ResetCounter(5);
                return;
            case ADU_COUNT_RECEIVED:
            case ADU_COUNT_DELIVERED:
            case BUNDLE_COUNT_DELIVERED:
            case BUNDLE_COUNT_GENERATED_ACCEPTED:
            case BUNDLE_COUNT_GENERATED_REJECTED:
                nodeCounters[command->Payload.Counter] = 0;
                RustBpNode_ResetCounter(3);
                return;
        }
    }
    RustBpNode_Dispatch(3);
}

/** Read the common mission housekeeping time fields. */
static void ReadHousekeepingTime(int64 *monotonic, int64 *correlation)
{
    const CFE_TIME_SysTime_t tai = CFE_TIME_GetTAI();
    const bool clock_valid = CFE_TIME_GetClockState() == CFE_TIME_ClockState_VALID;
    const int64 epoch_time_ms = ((CFE_MISSION_TIME_EPOCH_HOUR * 60 +
        CFE_MISSION_TIME_EPOCH_MINUTE) * 60 + CFE_MISSION_TIME_EPOCH_SECOND) * 1000 +
        CFE_MISSION_TIME_EPOCH_MICROS / 1000;
    OS_time_t now;
    CFE_PSP_GetTime(&now);
    *monotonic = (int64)OS_TimeGetTotalMilliseconds(now);
    *correlation = RustBpNode_Correlation(
        clock_valid, (int64)tai.Seconds * 1000 + CFE_TIME_Sub2MicroSecs(tai.Subseconds) / 1000,
        *monotonic, CFE_MISSION_TIME_EPOCH_YEAR,
        CFE_MISSION_TIME_EPOCH_DAY, epoch_time_ms);
}

/** Describe the route table's service-1 destination in mission EID fields. */
static BPLib_EID_Pattern_t ContactDestination(uint64 destination)
{
    BPLib_EID_Pattern_t pattern = {0};
    if (destination != 0)
    {
        pattern.Scheme = BPLIB_EID_SCHEME_IPN;
        pattern.MinAllocator = pattern.MaxAllocator = destination >> 32;
        pattern.IpnSspFormat = pattern.MinAllocator == 0 ? BPLIB_EID_IPN_SSP_FORMAT_TWO_DIGIT :
                                                          BPLIB_EID_IPN_SSP_FORMAT_THREE_DIGIT;
        pattern.MinNode = pattern.MaxNode = (uint32)destination;
        pattern.MinService = pattern.MaxService = 1;
    }
    return pattern;
}

/** Match the command pattern against the configured IPN administrative EID. */
static bool IsLocalMibPattern(const BPLib_EID_Pattern_t *pattern, uint64 local)
{
    const uint64 allocator = local >> 32;
    const uint64 node = (uint32)local;
    return local != 0 && pattern->Scheme == BPLIB_EID_SCHEME_IPN &&
           pattern->IpnSspFormat == (allocator == 0 ? BPLIB_EID_IPN_SSP_FORMAT_TWO_DIGIT :
                                                    BPLIB_EID_IPN_SSP_FORMAT_THREE_DIGIT) &&
           (allocator == 0 ? pattern->MinAllocator == 0 && pattern->MaxAllocator == 0 :
                             pattern->MinAllocator <= allocator && allocator <= pattern->MaxAllocator) &&
           pattern->MaxNode != 0 &&
           pattern->MinNode <= node && node <= pattern->MaxNode && pattern->MinService == 0;
}

/** Publish the active node's administrative EID in the mission MIB packet. */
static bool SendNodeConfigHousekeeping(uint64 local)
{
    BPNode_NodeMibConfigHkTlm_t packet = {0};
    if (CFE_MSG_Init(&packet.TelemetryHeader.Msg,
                     CFE_SB_ValueToMsgId(BPNODE_NODE_MIB_CONFIG_HK_TLM_MID),
                     sizeof(packet)) != CFE_SUCCESS)
    {
        return false;
    }
    if (local != 0)
    {
        BPLib_EID_t *eid = &packet.Payload.Values.InstanceEID;
        eid->Scheme = BPLIB_EID_SCHEME_IPN;
        eid->Allocator = local >> 32;
        eid->Node = (uint32)local;
        eid->IpnSspFormat = eid->Allocator == 0 ? BPLIB_EID_IPN_SSP_FORMAT_TWO_DIGIT :
                                                  BPLIB_EID_IPN_SSP_FORMAT_THREE_DIGIT;
    }
    /* Both configured EIDs select the native TCPCL profile. */
    if (getenv("RUST_BPNODE_TCPCL_LOCAL_EID") != NULL &&
        getenv("RUST_BPNODE_TCPCL_PEER_EID") != NULL)
    {
        packet.Payload.Values.Configs[PARAM_SET_MAX_BUNDLE_LENGTH] = RustBpNode_TcpclBundleLimit();
    }
    ReadHousekeepingTime(&packet.Payload.MonotonicTime, &packet.Payload.CorrelationFactor);
    CFE_SB_TimeStampMsg(&packet.TelemetryHeader.Msg);
    return CFE_SB_TransmitMsg(&packet.TelemetryHeader.Msg, true) == CFE_SUCCESS;
}

/** Track successful ADU ingress and delivery between reports on the cFE task. */
typedef struct
{
    int64 SinceMs;
    uint64 Bits;
    uint64 Count;
    uint64 DeliveredBits;
    uint64 DeliveredCount;
} AduRates;

#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
/** Add one ADU to an interval without overflowing its totals. */
static void CountAdu(uint64 *bits, uint64 *count, size_t length)
{
    const uint64 added = (uint64)length * 8;
    *bits += added <= UINT64_MAX - *bits ? added : UINT64_MAX - *bits;
    if (*count != UINT64_MAX)
    {
        ++*count;
    }
}

#endif

/** Convert interval totals to whole units per second using milliseconds. */
static uint64 RatePerSecond(uint64 total, uint64 intervalMs)
{
    const uint64 scaled = total > UINT64_MAX / 1000 ? UINT64_MAX : total * 1000;
    return scaled / (intervalMs == 0 ? 1 : intervalMs);
}

/** Publish retained bundle count and elapsed time since node initialization. */
static bool SendNodeReportsHousekeeping(int64 initializedMs, uint32 bootEra, AduRates *rates)
{
    BPNode_NodeMibReportsHkTlm_t packet = {0};
    const RustBpNode_StorageUsage_t stored = RustBpNode_StorageUsage();
    if (stored.DatabaseKb < 0 ||
        CFE_MSG_Init(&packet.TelemetryHeader.Msg, CFE_SB_ValueToMsgId(BPNODE_NODE_MIB_REPORTS_HK_TLM_MID),
                     sizeof(packet)) != CFE_SUCCESS)
    {
        return false;
    }
    packet.Payload.BundleCountStored = stored.BundleCount;
    packet.Payload.NodeStartupCounter = bootEra;
    ReadHousekeepingTime(&packet.Payload.MonotonicTime, &packet.Payload.CorrelationFactor);
    /* The C reference puts elapsed monotonic milliseconds in this field. */
    const int64 uptimeMs = packet.Payload.MonotonicTime - initializedMs;
    packet.Payload.SystemNodeUpTime = uptimeMs <= 0 ? 0 :
                                      uptimeMs > UINT32_MAX ? UINT32_MAX : (uint32)uptimeMs;
    const int64 intervalMs = packet.Payload.MonotonicTime - rates->SinceMs;
    const uint64 elapsed = intervalMs > 0 ? (uint64)intervalMs : 1;
    const RustBpNode_TransferTotals_t ingress = RustBpNode_TakeIngressTotals();
    packet.Payload.Rates[BUNDLE_INGRESS_RATE_BITS_PER_SEC] = RatePerSecond(ingress.Bits, elapsed);
    packet.Payload.Rates[BUNDLE_INGRESS_RATE_BUNDLES_PER_SEC] = RatePerSecond(ingress.Count, elapsed);
    const RustBpNode_TransferTotals_t rejected = RustBpNode_TakeRejectedIngressTotals();
    packet.Payload.Rates[BUNDLE_INGRESS_REJECT_RATE_BITS_PER_SEC] = RatePerSecond(rejected.Bits, elapsed);
    packet.Payload.Rates[BUNDLE_INGRESS_REJECT_RATE_BUNDLES_PER_SEC] = RatePerSecond(rejected.Count, elapsed);
    const RustBpNode_TransferTotals_t egress = RustBpNode_TakeEgressTotals();
    packet.Payload.Rates[BUNDLE_EGRESS_RATE_BITS_PER_SEC] = RatePerSecond(egress.Bits, elapsed);
    packet.Payload.Rates[BUNDLE_EGRESS_RATE_BUNDLES_PER_SEC] = RatePerSecond(egress.Count, elapsed);
    packet.Payload.Rates[ADU_RECV_RATE_BITS_PER_SEC] = RatePerSecond(rates->Bits, elapsed);
    packet.Payload.Rates[ADU_RECV_RATE_BUNDLES_PER_SEC] = RatePerSecond(rates->Count, elapsed);
    packet.Payload.Rates[ADU_DLVR_RATE_BITS_PER_SEC] = RatePerSecond(rates->DeliveredBits, elapsed);
    packet.Payload.Rates[ADU_DLVR_RATE_BUNDLES_PER_SEC] = RatePerSecond(rates->DeliveredCount, elapsed);
    CFE_SB_TimeStampMsg(&packet.TelemetryHeader.Msg);
    const bool sent = CFE_SB_TransmitMsg(&packet.TelemetryHeader.Msg, true) == CFE_SUCCESS;
    *rates = (AduRates){.SinceMs = packet.Payload.MonotonicTime};
    return sent;
}

/** Report live queued bundle storage in the C mission packet format. */
static bool SendStorageHousekeeping(void)
{
    BPNode_StorageHkTlm_t packet = {0};
    const RustBpNode_StorageUsage_t stored = RustBpNode_StorageUsage();
    if (stored.DatabaseKb < 0 ||
        CFE_MSG_Init(&packet.TelemetryHeader.Msg, CFE_SB_ValueToMsgId(BPNODE_STORAGE_HK_TLM_MID),
                     sizeof(packet)) != CFE_SUCCESS)
    {
        return false;
    }
    packet.Payload.KbStorageInUse = (size_t)stored.DatabaseKb;
    packet.Payload.KbBundlesInStor = (size_t)stored.BundleKb;
    ReadHousekeepingTime(&packet.Payload.MonotonicTime, &packet.Payload.CorrelationFactor);
    CFE_SB_TimeStampMsg(&packet.TelemetryHeader.Msg);
    return CFE_SB_TransmitMsg(&packet.TelemetryHeader.Msg, true) == CFE_SUCCESS;
}

/** Publish the operator lifecycle state of the provisioned contacts which fit the mission packet. */
static void SendContactHousekeeping(const ContactState states[32], uint64 primary, uint64 alternate)
{
    static BPNode_ChannelContactStatHkTlm_t packet;
    if (CFE_MSG_Init(&packet.TelemetryHeader.Msg,
                     CFE_SB_ValueToMsgId(BPNODE_CHANNEL_CONTACT_STAT_HK_TLM_MID),
                     sizeof(packet)) != CFE_SUCCESS)
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: contact housekeeping initialization failed\n");
        return;
    }
    memset(&packet.Payload, 0, sizeof(packet.Payload));
    /* The mission ABI fixes the number of reportable contacts and patterns. */
    for (size_t id = 0; id < sizeof(packet.Payload.ContactStatus) / sizeof(packet.Payload.ContactStatus[0]) && id < 32; ++id)
    {
        if (!(ProvisionedContacts & ((uint32)1 << id))) continue;
        packet.Payload.ContactStatus[id].State = states[id];
        uint64 legacy = id == 0 ? primary : (id == 1 ? alternate : 0);
        for (size_t n = 0; n < sizeof(packet.Payload.ContactStatus[id].DestEIDs) / sizeof(packet.Payload.ContactStatus[id].DestEIDs[0]); ++n)
        {
            uint64 dest = RustBpNode_ContactDestination(id, n, legacy);
            if (n && !dest) break;
            packet.Payload.ContactStatus[id].DestEIDs[n] = ContactDestination(dest);
        }
    }
    ReadHousekeepingTime(&packet.Payload.MonotonicTime, &packet.Payload.CorrelationFactor);
    CFE_SB_TimeStampMsg(&packet.TelemetryHeader.Msg);
    if (CFE_SB_TransmitMsg(&packet.TelemetryHeader.Msg, true) != CFE_SUCCESS)
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: contact housekeeping transmit failed\n");
    }
}

/** Validate the command receive timeout before cFE activates a table. */
static int32 ValidateConfig(void *data)
{
    const uint32 timeout = *(const uint32 *)data;
    return timeout >= 10 && timeout <= 1000 ? CFE_SUCCESS : -1;
}

/** Copy a single-word table while holding its cFE table address. */
static CFE_Status_t ReadTableWord(CFE_TBL_Handle_t table, uint32 *value)
{
    void *data = NULL;
    CFE_Status_t status = CFE_TBL_GetAddress(&data, table);
    if (status == CFE_SUCCESS || status == CFE_TBL_INFO_UPDATED)
    {
        *value = *(const uint32 *)data;
        return CFE_TBL_ReleaseAddress(table);
    }
    return status;
}

/** Accept only provisioned contact enable bits. */
static int32 ValidateContacts(void *data)
{
    return (*(const uint32 *)data & ~ProvisionedContacts) == 0 ? CFE_SUCCESS : -1;
}

/* Share the configured contact schedule across the language boundary. */
typedef struct
{
    uint64 PrimaryStart;
    uint64 PrimaryEnd;
    uint64 AlternateStart;
    uint64 AlternateEnd;
} RustBpNode_Schedule_t;

/** Accept a bounded DTN-time window or the unrestricted zero pair. */
static bool ValidWindow(uint64 start, uint64 end)
{
    return (start == 0 && end == 0) || start < end;
}

/* Check table entries before enabling the new schedule. */
static int32 ValidateSchedule(void *data)
{
    const RustBpNode_Schedule_t *schedule = data;
    return ValidWindow(schedule->PrimaryStart, schedule->PrimaryEnd) &&
           ValidWindow(schedule->AlternateStart, schedule->AlternateEnd) ? CFE_SUCCESS : -1;
}

/** Copy the active schedule into Rust, then release the table buffer. */
static CFE_Status_t ApplySchedule(CFE_TBL_Handle_t table)
{
    void *data = NULL;
    CFE_Status_t status = CFE_TBL_GetAddress(&data, table);
    if (status == CFE_SUCCESS || status == CFE_TBL_INFO_UPDATED)
    {
        const RustBpNode_Schedule_t *schedule = data;
        RustBpNode_SetSchedule(schedule->PrimaryStart, schedule->PrimaryEnd,
                               schedule->AlternateStart, schedule->AlternateEnd);
        return CFE_TBL_ReleaseAddress(table);
    }
    return status;
}

/* The main task owns the bus and ES lifecycle. Only Done is inspected
 * before join, under Lock. The worker never calls cFE or uses the pipe. */
typedef struct
{
    pthread_mutex_t Lock;
    bool Done;
    bool Egress;
    uint32 Era;
} RustBpNode_Startup;

/** Preserve transport validation order and reserve an era only for a valid node. */
static void *InitializeBackend(void *arg)
{
    RustBpNode_Startup *startup = arg;
    startup->Egress = RustBpNode_StartEgress();
    if (startup->Egress
#ifdef RUST_BPNODE_DELIVERY_MID
        && RustBpNode_StartIngress()
#endif
    )
    {
        startup->Era = RustBpNode_AdvanceBootEra();
    }
    pthread_mutex_lock(&startup->Lock);
    startup->Done = true;
    pthread_mutex_unlock(&startup->Lock);
    return NULL;
}

/** Subscribe to BPNode commands and publish its node MIB counters packet on request. */
void RustBpNode_AppMain(void)
{
    uint32 status = CFE_ES_RunStatus_APP_RUN;
    CFE_SB_PipeId_t pipe;
    CFE_SB_Buffer_t *buffer;
    BPNode_NodeMibCountersHkTlm_t telemetry = {0};
    CFE_TBL_Handle_t table;
    uint32 timeout = 250;
    CFE_TBL_Handle_t contact_table;
    CFE_TBL_Handle_t schedule_table;
    const RustBpNode_Schedule_t default_schedule = {0};
    uint32 contacts;
    ContactState contactStates[32];
    ProvisionedContacts = RustBpNode_LoadRoutes();
    if (!ProvisionedContacts)
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: invalid outbound routing table\n");
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_ERROR);
        return;
    }
    for (uint32 id = 0; id < 32; ++id) contactStates[id] = CONTACT_STARTED;
#ifdef RUST_BPNODE_CONTACT_SMOKE
    const uint32 default_contacts = 0;
#else
    const uint32 default_contacts = ProvisionedContacts;
#endif
    const uint32 default_timeout = 250;

#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
    CFE_TBL_Handle_t route_table;
    RustBpNode_Route_t route;
    RustBpNode_Route_t default_route = {RUST_BPNODE_SOURCE, RUST_BPNODE_DEST, RUST_BPNODE_ALT_DEST};

    if (CFE_TBL_Register(&route_table, "Route", sizeof(default_route), CFE_TBL_OPT_DEFAULT,
                         ValidateRoute) != CFE_SUCCESS ||
        ValidateRoute(&default_route) != CFE_SUCCESS ||
        LoadStartupRoute(route_table, &default_route) != CFE_SUCCESS ||
        ReadRoute(route_table, &route) != CFE_SUCCESS)
    {
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_ERROR);
        return;
    }
#endif

    if (CFE_TBL_Register(&schedule_table, "Schedule", sizeof(default_schedule), CFE_TBL_OPT_DEFAULT,
                         ValidateSchedule) != CFE_SUCCESS ||
        CFE_TBL_Load(schedule_table, CFE_TBL_SRC_ADDRESS, &default_schedule) != CFE_SUCCESS ||
        ApplySchedule(schedule_table) != CFE_SUCCESS ||
        CFE_TBL_Register(&contact_table, "Contacts", sizeof(default_contacts), CFE_TBL_OPT_DEFAULT,
                         ValidateContacts) != CFE_SUCCESS ||
        CFE_TBL_Load(contact_table, CFE_TBL_SRC_ADDRESS, &default_contacts) != CFE_SUCCESS ||
        ReadTableWord(contact_table, &contacts) != CFE_SUCCESS ||
        CFE_TBL_Register(&table, "Config", sizeof(default_timeout), CFE_TBL_OPT_DEFAULT,
                         ValidateConfig) != CFE_SUCCESS ||
        CFE_TBL_Load(table, CFE_TBL_SRC_ADDRESS, &default_timeout) != CFE_SUCCESS ||
        ReadTableWord(table, &timeout) != CFE_SUCCESS ||
        CFE_SB_CreatePipe(&pipe, 16, "RUST_BPNODE_CMD") != CFE_SUCCESS ||
        CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BPNODE_CMD_MID), pipe) != CFE_SUCCESS ||
        CFE_MSG_Init(&telemetry.TelemetryHeader.Msg,
                     CFE_SB_ValueToMsgId(BPNODE_NODE_MIB_COUNTERS_HK_TLM_MID),
                     sizeof(telemetry)) != CFE_SUCCESS)
    {
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_ERROR);
        return;
    }

#ifdef RUST_BPNODE_ADU_MID
    if (CFE_SB_Subscribe(CFE_SB_ValueToMsgId(RUST_BPNODE_ADU_MID), pipe) != CFE_SUCCESS
#ifdef RUST_BPNODE_ALT_ADU_MID
        || RUST_BPNODE_ADU_MID == RUST_BPNODE_ALT_ADU_MID
        || CFE_SB_Subscribe(CFE_SB_ValueToMsgId(RUST_BPNODE_ALT_ADU_MID), pipe) != CFE_SUCCESS
#endif
    )
    {
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_ERROR);
        return;
    }
#endif
    RustBpNode_SetContacts(EffectiveContacts(contacts, contactStates));
#if !defined(RUST_BPNODE_DELIVERY_MID) || defined(RUST_BPNODE_ALT_ADU_MID)
    /* Even a source needs ingress to authenticate returning custody signals.
     * This static packet profile does not route a second application stream. */
    if (getenv("RUST_BPNODE_EPP_ROLE") != NULL || getenv("RUST_BPNODE_LTP_ROLE") != NULL)
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: protected packet transport needs duplex single-pair routing\n");
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_ERROR);
        return;
    }
#endif
    /* All tables and subscriptions are installed. Service ES while storage
     * synchronizes. The 16-slot pipe buffers early traffic, with no dispatch
     * or application readiness until the worker returns a committed era. */
    RustBpNode_Startup startup = {.Lock = PTHREAD_MUTEX_INITIALIZER};
    pthread_t worker;
    if (pthread_create(&worker, NULL, InitializeBackend, &startup) != 0)
    {
        pthread_mutex_destroy(&startup.Lock);
        CFE_ES_WriteToSysLog("RUST_BPNODE: cannot create startup worker\n");
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_ERROR);
        return;
    }
    bool completed = false;
    while (CFE_ES_RunLoop(&status))
    {
        pthread_mutex_lock(&startup.Lock);
        completed = startup.Done;
        pthread_mutex_unlock(&startup.Lock);
        if (completed)
        {
            break;
        }
        /* Yield between control checks. Never cancel a durable write. */
        if (OS_TaskDelay(10) != OS_SUCCESS)
        {
            status = CFE_ES_RunStatus_APP_ERROR;
            break;
        }
    }
    /* Also join on ES stop/restart, before releasing state or unloading. */
    const int joined = pthread_join(worker, NULL);
    pthread_mutex_destroy(&startup.Lock);
    const uint32 bootEra = startup.Era;
    if (joined != 0 || bootEra == 0 || !completed || !CFE_ES_RunLoop(&status))
    {
        if (status == CFE_ES_RunStatus_APP_RUN)
        {
            status = CFE_ES_RunStatus_APP_ERROR;
        }
        if (!startup.Egress)
        {
            CFE_ES_WriteToSysLog("RUST_BPNODE: egress initialization failed\n");
        }
#ifdef RUST_BPNODE_DELIVERY_MID
        RustBpNode_StopIngress();
#endif
        RustBpNode_StopEgress();
        CFE_ES_ExitApp(status);
        return;
    }
    OS_time_t initialized;
    CFE_PSP_GetTime(&initialized);
    const int64 initializedMs = (int64)OS_TimeGetTotalMilliseconds(initialized);
    AduRates rates = {.SinceMs = initializedMs};
    CFE_ES_WriteToSysLog("RUST_BPNODE: command pipe ready\n");
    while (CFE_ES_RunLoop(&status))
    {
        CFE_Status_t received;
        CFE_TBL_Manage(contact_table);
        CFE_TBL_Manage(schedule_table);
        if (ReadTableWord(contact_table, &contacts) != CFE_SUCCESS ||
            ApplySchedule(schedule_table) != CFE_SUCCESS)
        {
            status = CFE_ES_RunStatus_APP_ERROR;
            break;
        }
        RustBpNode_SetContacts(EffectiveContacts(contacts, contactStates));
#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
        CFE_TBL_Manage(route_table);
        if (ReadRoute(route_table, &route) != CFE_SUCCESS)
        {
            status = CFE_ES_RunStatus_APP_ERROR;
            break;
        }
#endif
#ifdef RUST_BPNODE_DELIVERY_MID
        const int32 delivered = RustBpNode_Deliver(route.LocalNode, PublishAdu);
        if (delivered > 0)
        {
            CountAdu(&rates.DeliveredBits, &rates.DeliveredCount, (size_t)delivered);
            IncrementNodeCounter(&telemetry.Payload.NodeCounters[ADU_COUNT_DELIVERED]);
            IncrementNodeCounter(&telemetry.Payload.NodeCounters[BUNDLE_COUNT_DELIVERED]);
        }
#endif
        CFE_TBL_Manage(table);
        if (ReadTableWord(table, &timeout) != CFE_SUCCESS)
        {
            status = CFE_ES_RunStatus_APP_ERROR;
            break;
        }
        received = CFE_SB_ReceiveBuffer(&buffer, pipe, (int32)timeout);
        if (received == CFE_SUCCESS)
        {
#ifdef RUST_BPNODE_ADU_MID
            CFE_SB_MsgId_t mid;
            uint64 destination = 0;
            if (CFE_MSG_GetMsgId(&buffer->Msg, &mid) == CFE_SUCCESS)
            {
                if (CFE_SB_MsgId_Equal(mid, CFE_SB_ValueToMsgId(RUST_BPNODE_ADU_MID)))
                {
                    destination = route.DestinationNode;
                }
#ifdef RUST_BPNODE_ALT_ADU_MID
                else if (CFE_SB_MsgId_Equal(mid, CFE_SB_ValueToMsgId(RUST_BPNODE_ALT_ADU_MID)))
                {
                    destination = route.AlternateDestinationNode;
                }
#endif
            }
            if (destination != 0)
            {
                CFE_MSG_Size_t size;
                RustBpNode_BundleIdentity_t identity;
                IncrementNodeCounter(&telemetry.Payload.NodeCounters[ADU_COUNT_RECEIVED]);
                if (CFE_MSG_GetSize(&buffer->Msg, &size) == CFE_SUCCESS &&
                    size <= CFE_MISSION_SB_MAX_SB_MSG_SIZE &&
                    RustBpNode_AdmitWithIdentity((const uint8 *)buffer, size, route.LocalNode, destination, &identity))
                {
                    PublishSendIndication(&buffer->Msg, mid, &identity);
#ifdef RUST_BPNODE_SMOKE
                    CFE_ES_WriteToSysLog("RUST_BPNODE: ADU queued for IPN node %llu\n",
                                         (unsigned long long)destination);
#endif
                    CountAdu(&rates.Bits, &rates.Count, size);
                    IncrementNodeCounter(&telemetry.Payload.NodeCounters[BUNDLE_COUNT_GENERATED_ACCEPTED]);
                }
                else
                {
                    IncrementNodeCounter(&telemetry.Payload.NodeCounters[BUNDLE_COUNT_GENERATED_REJECTED]);
                    CFE_ES_WriteToSysLog("RUST_BPNODE: ADU queue admission failed\n");
                }
                continue;
            }
#endif
#if defined(RUST_BPNODE_SMOKE) && defined(RUST_BPNODE_DELIVERY_MID) && defined(RUST_BPNODE_ADU_MID)
            if (SeedDeliveryFixture(&buffer->Msg, route_table, &route))
            {
                continue;
            }
#endif
#ifdef RUST_BPNODE_CONTACT_SMOKE
            CFE_MSG_FcnCode_t contact_code;
            if (CFE_MSG_GetFcnCode(&buffer->Msg, &contact_code) == CFE_SUCCESS && contact_code == 125)
            {
                const uint32 open = 3;
                const uint64 now = RustBpNode_DtnNow();
                const RustBpNode_Schedule_t schedule = {now + 1500, now + 9000, now + 1500, now + 9000};
                if (contacts == 0 && RustBpNode_Forwarded() == 0 && now != 0 &&
                    CFE_TBL_Load(schedule_table, CFE_TBL_SRC_ADDRESS, &schedule) == CFE_SUCCESS &&
                    CFE_TBL_Load(contact_table, CFE_TBL_SRC_ADDRESS, &open) == CFE_SUCCESS)
                {
                    CFE_ES_WriteToSysLog("RUST_BPNODE: opened previously closed contacts\n");
                }
                continue;
            }
#endif
#ifdef RUST_BPNODE_CONTACT_SMOKE
            if (CFE_MSG_GetFcnCode(&buffer->Msg, &contact_code) == CFE_SUCCESS && contact_code == 124)
            {
                if (contacts == 3 && RustBpNode_Forwarded() == 0)
                {
                    CFE_ES_WriteToSysLog("RUST_BPNODE: held traffic before scheduled start\n");
                }
                continue;
            }
#endif
            uint32 command = Classify(&buffer->Msg);
            if (command == 14)
            {
                if (!SendNodeReportsHousekeeping(initializedMs, bootEra, &rates))
                {
                    RustBpNode_Dispatch(3);
                }
                continue;
            }
            if (command == 13)
            {
                const BPNode_SetMibItemCmd_t *set = (const BPNode_SetMibItemCmd_t *)buffer;
                uint64 local = 0;
#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
                local = route.LocalNode;
#endif
                const bool accepted = set->Payload.MibItem == PARAM_SET_MAX_BUNDLE_LENGTH &&
                    getenv("RUST_BPNODE_TCPCL_LOCAL_EID") != NULL &&
                    getenv("RUST_BPNODE_TCPCL_PEER_EID") != NULL &&
                    IsLocalMibPattern(&set->Payload.EidPattern, local) &&
                    RustBpNode_SetTcpclBundleLimit(set->Payload.Value);
                RustBpNode_Dispatch(accepted ? 0 : 3);
                continue;
            }
            if (command == 12)
            {
                uint64 local = 0;
#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
                local = route.LocalNode;
#endif
                if (!SendNodeConfigHousekeeping(local))
                {
                    RustBpNode_Dispatch(3);
                }
                continue;
            }
            if (command == 11)
            {
                if (!SendStorageHousekeeping())
                {
                    RustBpNode_Dispatch(3);
                }
                continue;
            }
            if (command == 10)
            {
                RustBpNode_CleanStorage();
                continue;
            }
            if (command == 9)
            {
                const BPNode_ResetErrorCountersCmd_t *reset = (const BPNode_ResetErrorCountersCmd_t *)buffer;
                if (reset->Payload.MibArrayIndex < BPLIB_MAX_NUM_MIB_SETS)
                {
                    /* Clear the implemented members of the C error-reset set. */
                    telemetry.Payload.NodeCounters[BUNDLE_COUNT_GENERATED_REJECTED] = 0;
                    RustBpNode_ResetCounter(1);
                }
                else
                {
                    RustBpNode_Dispatch(3);
                }
                continue;
            }
            if (command == 8)
            {
#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
                SendContactHousekeeping(contactStates, route.DestinationNode, route.AlternateDestinationNode);
#else
                SendContactHousekeeping(contactStates, 0, 0);
#endif
                continue;
            }
            if (command == 7)
            {
                /* All four mission contact packets carry the same ContactId payload. */
                CFE_MSG_FcnCode_t code = 0;
                uint32 id;
                memcpy(&id, (const unsigned char *)buffer + offsetof(BPNode_ContactSetupCmd_t, Payload.ContactId), sizeof(id));
                CFE_MSG_GetFcnCode(&buffer->Msg, &code);
                if (ChangeContact(contactStates, id, code))
                {
                    RustBpNode_SetContacts(EffectiveContacts(contacts, contactStates));
                    RustBpNode_Dispatch(0);
                }
                else
                {
                    RustBpNode_Dispatch(3);
                }
                continue;
            }
            if (command == 6)
            {
                CFE_MSG_FcnCode_t code = 0;
                CFE_MSG_GetFcnCode(&buffer->Msg, &code);
                CFE_ES_WriteToSysLog("RUST_BPNODE: directive %u is a compatibility no-op\n",
                                     (unsigned)code);
            }
            if (command == 5)
            {
                ResetCounter(buffer, telemetry.Payload.NodeCounters);
                continue;
            }
            if (command == 1 || command == 4)
            {
                telemetry.Payload.NodeCounters[ADU_COUNT_RECEIVED] = 0;
                telemetry.Payload.NodeCounters[ADU_COUNT_DELIVERED] = 0;
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_DELIVERED] = 0;
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_GENERATED_ACCEPTED] = 0;
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_GENERATED_REJECTED] = 0;
            }
            if (RustBpNode_Dispatch(command))
            {
                const uint64 counters = RustBpNode_Directives();
                ReadHousekeepingTime(&telemetry.Payload.MonotonicTime, &telemetry.Payload.CorrelationFactor);
                telemetry.Payload.NodeCounters[BUNDLE_AGENT_ACCEPTED_DIRECTIVE_COUNT] = (uint32)(counters >> 32);
                telemetry.Payload.NodeCounters[BUNDLE_AGENT_REJECTED_DIRECTIVE_COUNT] = (uint32)counters;
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_RECEIVED] = RustBpNode_Received();
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_FORWARDED] = RustBpNode_Forwarded();
                const uint64 deletions = RustBpNode_Deletions();
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_DELETED_EXPIRED] = (uint32)deletions;
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_DELETED] = (uint32)(deletions >> 32);
                CFE_SB_TimeStampMsg(&telemetry.TelemetryHeader.Msg);
                if (CFE_SB_TransmitMsg(&telemetry.TelemetryHeader.Msg, true) != CFE_SUCCESS)
                {
                    CFE_ES_WriteToSysLog("RUST_BPNODE: housekeeping transmit failed\n");
                }
            }
        }
        else if (received != CFE_SB_TIME_OUT)
        {
            status = CFE_ES_RunStatus_APP_ERROR;
        }
    }
#ifdef RUST_BPNODE_DELIVERY_MID
    RustBpNode_StopIngress();
#endif
    RustBpNode_StopEgress();
    CFE_ES_ExitApp(status);
}

#ifdef RUST_BPNODE_SMOKE
/** Send a header-only BPNode command over the same Software Bus as ground ingress. */
static bool SendCommand(CFE_MSG_FcnCode_t code)
{
    CFE_MSG_CommandHeader_t command = {0};
    return CFE_MSG_Init(&command.Msg, CFE_SB_ValueToMsgId(BPNODE_CMD_MID), sizeof(command)) == CFE_SUCCESS &&
           CFE_MSG_SetFcnCode(&command.Msg, code) == CFE_SUCCESS &&
           CFE_SB_TransmitMsg(&command.Msg, true) == CFE_SUCCESS;
}

/** Send a mission individual-counter reset from the native smoke task. */
static bool SendCounterReset(uint16 index, uint32 counter)
{
    BPNode_ResetCounterCmd_t command = {0};
    if (CFE_MSG_Init(&command.CommandHeader.Msg, CFE_SB_ValueToMsgId(BPNODE_CMD_MID), sizeof(command)) != CFE_SUCCESS ||
        CFE_MSG_SetFcnCode(&command.CommandHeader.Msg, BPNODE_RESET_COUNTER_CC) != CFE_SUCCESS)
    {
        return false;
    }
    command.Payload.MibArrayIndex = index;
    command.Payload.Counter = counter;
    return CFE_SB_TransmitMsg(&command.CommandHeader.Msg, true) == CFE_SUCCESS;
}

/** Send representative authorization packets using their generated mission layouts. */
static bool SendAuthorizationCompatibilityCommands(void)
{
    BPNode_AddAuthSourcesCmd_t add = {0};
    BPNode_RemoveAuthReportToEidCmd_t remove = {0};
    const CFE_SB_MsgId_t mid = CFE_SB_ValueToMsgId(BPNODE_CMD_MID);
    return CFE_MSG_Init(&add.CommandHeader.Msg, mid, sizeof(add)) == CFE_SUCCESS &&
           CFE_MSG_SetFcnCode(&add.CommandHeader.Msg, BPNODE_ADD_AUTH_SOURCES_CC) == CFE_SUCCESS &&
           CFE_SB_TransmitMsg(&add.CommandHeader.Msg, true) == CFE_SUCCESS &&
           CFE_MSG_Init(&remove.CommandHeader.Msg, mid, sizeof(remove)) == CFE_SUCCESS &&
           CFE_MSG_SetFcnCode(&remove.CommandHeader.Msg, BPNODE_REMOVE_AUTH_REPORT_TO_EID_CC) == CFE_SUCCESS &&
           CFE_SB_TransmitMsg(&remove.CommandHeader.Msg, true) == CFE_SUCCESS;
}

/** Send the shared mission contact command layout from the smoke task. */
static bool SendContactCommand(CFE_MSG_FcnCode_t code, uint32 id)
{
    BPNode_ContactSetupCmd_t command = {0};
    if (CFE_MSG_Init(&command.CommandHeader.Msg, CFE_SB_ValueToMsgId(BPNODE_CMD_MID), sizeof(command)) != CFE_SUCCESS ||
        CFE_MSG_SetFcnCode(&command.CommandHeader.Msg, code) != CFE_SUCCESS)
    {
        return false;
    }
    command.Payload.ContactId = id;
    return CFE_SB_TransmitMsg(&command.CommandHeader.Msg, true) == CFE_SUCCESS;
}

/** Verify the wire representation of a configured contact destination. */
static bool MatchesContactDestination(const BPLib_EID_Pattern_t *pattern, uint64 destination)
{
    if (destination == 0)
    {
        const BPLib_EID_Pattern_t empty = {0};
        return memcmp(pattern, &empty, sizeof(empty)) == 0;
    }
    const uint64 allocator = destination >> 32;
    return pattern->Scheme == BPLIB_EID_SCHEME_IPN &&
           pattern->IpnSspFormat == (allocator == 0 ? BPLIB_EID_IPN_SSP_FORMAT_TWO_DIGIT :
                                                    BPLIB_EID_IPN_SSP_FORMAT_THREE_DIGIT) &&
           pattern->MinAllocator == allocator && pattern->MaxAllocator == allocator &&
           pattern->MinNode == (uint32)destination && pattern->MaxNode == (uint32)destination &&
           pattern->MinService == 1 && pattern->MaxService == 1;
}

/** Check mission contact telemetry after a lifecycle command. */
static bool CheckContactHousekeeping(CFE_SB_PipeId_t pipe, ContactState expected, uint64 primary, uint64 alternate)
{
    CFE_SB_Buffer_t *buffer;
    CFE_MSG_Size_t size;
    const BPNode_ChannelContactStatHkTlm_t *packet;
    if (!SendCommand(BPNODE_SEND_CHANNEL_CONTACT_STAT_HK_CC) ||
        CFE_SB_ReceiveBuffer(&buffer, pipe, 3000) != CFE_SUCCESS ||
        CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS || size != sizeof(*packet))
    {
        return false;
    }
    packet = (const BPNode_ChannelContactStatHkTlm_t *)buffer;
    return packet->Payload.ContactStatus[0].State == expected &&
           packet->Payload.ContactStatus[1].State == CONTACT_STARTED &&
           MatchesContactDestination(&packet->Payload.ContactStatus[0].DestEIDs[0], primary) &&
           MatchesContactDestination(&packet->Payload.ContactStatus[1].DestEIDs[0], alternate);
}

/** Send a sized no-op mission directive with a zeroed example payload. */
static bool SendPlaceholderCommand(CFE_MSG_CommandHeader_t *header, size_t size, CFE_MSG_FcnCode_t code)
{
    return CFE_MSG_Init(&header->Msg, CFE_SB_ValueToMsgId(BPNODE_CMD_MID), size) == CFE_SUCCESS &&
           CFE_MSG_SetFcnCode(&header->Msg, code) == CFE_SUCCESS &&
           CFE_SB_TransmitMsg(&header->Msg, true) == CFE_SUCCESS;
}

/** Exercise all three compatibility placeholders over the Software Bus. */
static bool SendStorageCompatibilityCommands(void)
{
    BPNode_RemoveMibArrayKeyCmd_t key = {0};
    BPNode_AddStorageAllocationCmd_t add = {0};
    BPNode_RemoveStorageAllocationCmd_t remove = {0};
    return SendPlaceholderCommand(&key.CommandHeader, sizeof(key), BPNODE_REMOVE_MIB_ARRAY_KEY_CC) &&
           SendPlaceholderCommand(&add.CommandHeader, sizeof(add), BPNODE_ADD_STORAGE_ALLOCATION_CC) &&
           SendPlaceholderCommand(&remove.CommandHeader, sizeof(remove), BPNODE_REMOVE_STORAGE_ALLOCATION_CC);
}

/** Send a correctly sized error-counter reset with the requested MIB index. */
static bool SendErrorCounterReset(uint16 index)
{
    BPNode_ResetErrorCountersCmd_t command = {0};
    if (CFE_MSG_Init(&command.CommandHeader.Msg, CFE_SB_ValueToMsgId(BPNODE_CMD_MID), sizeof(command)) != CFE_SUCCESS ||
        CFE_MSG_SetFcnCode(&command.CommandHeader.Msg, BPNODE_RESET_ERROR_COUNTERS_CC) != CFE_SUCCESS)
    {
        return false;
    }
    command.Payload.MibArrayIndex = index;
    return CFE_SB_TransmitMsg(&command.CommandHeader.Msg, true) == CFE_SUCCESS;
}

/** Confirm that the native app publishes the mission storage packet. */
static bool CheckStorageHousekeeping(CFE_SB_PipeId_t pipe, size_t expectedBundles)
{
    CFE_SB_Buffer_t *buffer;
    CFE_MSG_Size_t size;
    if (!SendCommand(BPNODE_SEND_STORAGE_HK_CC) ||
        CFE_SB_ReceiveBuffer(&buffer, pipe, 3000) != CFE_SUCCESS ||
        CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS ||
        size != sizeof(BPNode_StorageHkTlm_t))
    {
        return false;
    }
    const BPNode_StorageHkTlm_t *packet = (const BPNode_StorageHkTlm_t *)buffer;
    return packet->Payload.KbBundlesInStor == expectedBundles &&
           packet->Payload.KbStorageInUse >= expectedBundles &&
           (expectedBundles == 0 || packet->Payload.KbStorageInUse != 0);
}

/** Check the mission instance EID after a route table activation. */
static bool CheckNodeConfigHousekeeping(CFE_SB_PipeId_t pipe, uint64 local, uint32 expectedLimit)
{
    CFE_SB_Buffer_t *buffer;
    CFE_MSG_Size_t size;
    if (!SendCommand(BPNODE_SEND_NODE_MIB_CONFIG_HK_CC) ||
        CFE_SB_ReceiveBuffer(&buffer, pipe, 3000) != CFE_SUCCESS ||
        CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS ||
        size != sizeof(BPNode_NodeMibConfigHkTlm_t))
    {
        return false;
    }
    const BPNode_NodeMibConfigHkTlm_t *packet = (const BPNode_NodeMibConfigHkTlm_t *)buffer;
    const BPLib_EID_t *eid = &packet->Payload.Values.InstanceEID;
    return eid->Scheme == BPLIB_EID_SCHEME_IPN && eid->Allocator == 0 &&
           eid->IpnSspFormat == BPLIB_EID_IPN_SSP_FORMAT_TWO_DIGIT &&
           eid->Node == local && eid->Service == 0 &&
           packet->Payload.Values.Configs[PARAM_SET_MAX_BUNDLE_LENGTH] ==
               expectedLimit;
}

/** Send a local-node bundle length command using the C mission packet. */
static bool SendBundleLimitCommand(uint64 local, uint32 value, uint64 maxAllocator)
{
    BPNode_SetMibItemCmd_t command = {0};
    if (CFE_MSG_Init(&command.CommandHeader.Msg, CFE_SB_ValueToMsgId(BPNODE_CMD_MID), sizeof(command)) != CFE_SUCCESS ||
        CFE_MSG_SetFcnCode(&command.CommandHeader.Msg, BPNODE_SET_MIB_ITEM_CC) != CFE_SUCCESS)
    {
        return false;
    }
    command.Payload.EidPattern = ContactDestination(local);
    command.Payload.EidPattern.MinService = command.Payload.EidPattern.MaxService = 0;
    command.Payload.EidPattern.MaxAllocator = maxAllocator;
    command.Payload.MibItem = PARAM_SET_MAX_BUNDLE_LENGTH;
    command.Payload.Value = value;
    return CFE_SB_TransmitMsg(&command.CommandHeader.Msg, true) == CFE_SUCCESS;
}

#ifdef RUST_BPNODE_CONTACT_SMOKE
/** Verify storage, uptime, and traffic rates in the C mission telemetry packet. */
static bool CheckNodeReportsHousekeeping(CFE_SB_PipeId_t pipe, uint32 expected, uint32 expectedEra,
                                         int64 *initializedMs, uint32 minimumUptimeMs, uint64 *previousUptimeMs, bool expectAduRate, bool expectDeliveryRate, bool expectLoopbackRate)
{
    CFE_SB_Buffer_t *buffer;
    CFE_MSG_Size_t size;
    if (!SendCommand(BPNODE_SEND_NODE_MIB_REPORTS_HK_CC) ||
        CFE_SB_ReceiveBuffer(&buffer, pipe, 3000) != CFE_SUCCESS ||
        CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS ||
        size != sizeof(BPNode_NodeMibReportsHkTlm_t))
    {
        return false;
    }
    const BPNode_NodeMibReportsHkTlm_t *packet = (const BPNode_NodeMibReportsHkTlm_t *)buffer;
    const int64 baseline = packet->Payload.MonotonicTime - packet->Payload.SystemNodeUpTime;
    /* Both scheduled ADUs and the inbound Software Bus fixture cross loopback. */
    const uint64 intervalMs = packet->Payload.SystemNodeUpTime - *previousUptimeMs;
    *previousUptimeMs = packet->Payload.SystemNodeUpTime;
    /* Two route fixtures leave the node and return. Delivery adds one inbound fixture. */
    if (packet->Payload.BundleCountStored != expected || packet->Payload.NodeStartupCounter != expectedEra ||
        packet->Payload.SystemNodeUpTime < minimumUptimeMs ||
        (packet->Payload.Rates[ADU_RECV_RATE_BITS_PER_SEC] != 0) != expectAduRate ||
        (packet->Payload.Rates[ADU_DLVR_RATE_BITS_PER_SEC] != 0) != expectDeliveryRate ||
        (packet->Payload.Rates[BUNDLE_EGRESS_RATE_BITS_PER_SEC] != 0) != expectLoopbackRate ||
        (packet->Payload.Rates[BUNDLE_INGRESS_RATE_BITS_PER_SEC] != 0) != expectLoopbackRate ||
        packet->Payload.Rates[BUNDLE_EGRESS_RATE_BUNDLES_PER_SEC] != RatePerSecond(expectLoopbackRate ? 3 : 0, intervalMs) ||
        packet->Payload.Rates[BUNDLE_INGRESS_RATE_BUNDLES_PER_SEC] != RatePerSecond(expectLoopbackRate ? 3 : 0, intervalMs) ||
        packet->Payload.Rates[BUNDLE_INGRESS_REJECT_RATE_BITS_PER_SEC] != 0 ||
        packet->Payload.Rates[BUNDLE_INGRESS_REJECT_RATE_BUNDLES_PER_SEC] != 0 ||
        (*initializedMs != -1 && *initializedMs != baseline))
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: unexpected report sample stored=%lu uptime=%lu interval=%lu adu=%lu delivery=%lu out=%lu in=%lu rejected=%lu expected_loopback=%u\n",
            (unsigned long)packet->Payload.BundleCountStored, (unsigned long)packet->Payload.SystemNodeUpTime,
            (unsigned long)intervalMs, (unsigned long)packet->Payload.Rates[ADU_RECV_RATE_BITS_PER_SEC],
            (unsigned long)packet->Payload.Rates[ADU_DLVR_RATE_BITS_PER_SEC],
            (unsigned long)packet->Payload.Rates[BUNDLE_EGRESS_RATE_BUNDLES_PER_SEC],
            (unsigned long)packet->Payload.Rates[BUNDLE_INGRESS_RATE_BUNDLES_PER_SEC],
            (unsigned long)packet->Payload.Rates[BUNDLE_INGRESS_REJECT_RATE_BUNDLES_PER_SEC],
            (unsigned int)expectLoopbackRate);
        return false;
    }
    *initializedMs = baseline;
    return true;
}

#endif

/** Check both directive counters in the received mission telemetry packet. */
static bool CheckHousekeeping(CFE_SB_PipeId_t pipe, uint32 accepted, uint32 rejected)
{
    CFE_SB_Buffer_t *buffer;
    CFE_MSG_Size_t size;
    const BPNode_NodeMibCountersHkTlm_t *telemetry;
    if (!SendCommand(BPNODE_SEND_NODE_MIB_COUNTERS_HK_CC) ||
        CFE_SB_ReceiveBuffer(&buffer, pipe, 3000) != CFE_SUCCESS ||
        CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS ||
        size != sizeof(*telemetry))
    {
        return false;
    }
    telemetry = (const BPNode_NodeMibCountersHkTlm_t *)buffer;
    return telemetry->Payload.NodeCounters[BUNDLE_AGENT_ACCEPTED_DIRECTIVE_COUNT] == accepted &&
           telemetry->Payload.NodeCounters[BUNDLE_AGENT_REJECTED_DIRECTIVE_COUNT] == rejected;
}

#if defined(RUST_BPNODE_CONTACT_SMOKE) && defined(RUST_BPNODE_ADU_MID)
/** Verify the sender receives the BP source and complete creation timestamp. */
static bool CheckSendIndication(CFE_SB_PipeId_t pipe, uint32 requestMid, uint64 source, uint64 sequence)
{
    CFE_SB_Buffer_t *buffer;
    CFE_MSG_Size_t size;
    CFE_SB_MsgId_t mid;
    if (CFE_SB_ReceiveBuffer(&buffer, pipe, 3000) != CFE_SUCCESS ||
        CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS || size != sizeof(RustBpNode_SendIndication_t) ||
        CFE_MSG_GetMsgId(&buffer->Msg, &mid) != CFE_SUCCESS || CFE_SB_MsgIdToValue(mid) != RUST_BPNODE_SEND_IND_MID)
    {
        return false;
    }
    const RustBpNode_SendIndication_t *packet = (const RustBpNode_SendIndication_t *)buffer;
    return packet->RequestMid == requestMid && packet->Bundle.SourceNode == source &&
           packet->Bundle.SourceService == 1 && packet->Bundle.CreationTimeMs > 0 &&
           packet->Bundle.Sequence == sequence;
}

/** Verify successful and refused ADUs in the mission Node MIB counters. */
static bool CheckGenerationCounters(CFE_SB_PipeId_t pipe, uint32 received, uint32 accepted, uint32 rejected)
{
    CFE_SB_Buffer_t *buffer;
    CFE_MSG_Size_t size;
    if (!SendCommand(BPNODE_SEND_NODE_MIB_COUNTERS_HK_CC) ||
        CFE_SB_ReceiveBuffer(&buffer, pipe, 3000) != CFE_SUCCESS ||
        CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS ||
        size != sizeof(BPNode_NodeMibCountersHkTlm_t))
    {
        return false;
    }
    const BPNode_NodeMibCountersHkTlm_t *packet = (const BPNode_NodeMibCountersHkTlm_t *)buffer;
    return packet->Payload.NodeCounters[ADU_COUNT_RECEIVED] == received &&
           packet->Payload.NodeCounters[BUNDLE_COUNT_GENERATED_ACCEPTED] == accepted &&
           packet->Payload.NodeCounters[BUNDLE_COUNT_GENERATED_REJECTED] == rejected;
}
#endif

#ifdef RUST_BPNODE_ADU_MID
/** Send a minimal Software Bus ADU through the configured ingress subscription. */
static bool SendAdu(CFE_SB_MsgId_t mid)
{
#ifdef RUST_BPNODE_CONTACT_SMOKE
    struct
    {
        CFE_MSG_CommandHeader_t Header;
        uint8 Payload[1100];
    } adu = {0};
#else
    struct { CFE_MSG_CommandHeader_t Header; } adu = {0};
#endif
    return CFE_MSG_Init(&adu.Header.Msg, mid, sizeof(adu)) == CFE_SUCCESS &&
           CFE_SB_TransmitMsg(&adu.Header.Msg, true) == CFE_SUCCESS;
}
#endif

#if defined(RUST_BPNODE_DELIVERY_MID) && defined(RUST_BPNODE_ADU_MID)
/** Initialize a native Table Services ground command before filling its payload. */
static bool InitTableCommand(CFE_MSG_Message_t *message, size_t size, CFE_MSG_FcnCode_t code)
{
    return CFE_MSG_Init(message, CFE_SB_ValueToMsgId(CFE_TBL_CMD_MID), size) == CFE_SUCCESS &&
           CFE_MSG_SetFcnCode(message, code) == CFE_SUCCESS;
}

/** Exercise the ground-command path for replacing the startup route file. */
static bool ActivateRouteFile(void)
{
    CFE_TBL_LoadCmd_t load = {0};
    CFE_TBL_ValidateCmd_t validate = {0};
    CFE_TBL_ActivateCmd_t activate = {0};

    if (!InitTableCommand(&load.CommandHeader.Msg, sizeof(load), CFE_TBL_LOAD_CC) ||
        !InitTableCommand(&validate.CommandHeader.Msg, sizeof(validate), CFE_TBL_VALIDATE_CC) ||
        !InitTableCommand(&activate.CommandHeader.Msg, sizeof(activate), CFE_TBL_ACTIVATE_CC))
    {
        return false;
    }
    memcpy(load.Payload.LoadFilename, "/cf/bp_update.tbl", sizeof("/cf/bp_update.tbl"));
    validate.Payload.ActiveTableFlag = CFE_TBL_BufferSelect_INACTIVE;
    memcpy(validate.Payload.TableName, "RUST_BPNODE.Route", sizeof("RUST_BPNODE.Route"));
    memcpy(activate.Payload.TableName, "RUST_BPNODE.Route", sizeof("RUST_BPNODE.Route"));
    if (CFE_SB_TransmitMsg(&load.CommandHeader.Msg, true) != CFE_SUCCESS ||
        CFE_SB_TransmitMsg(&validate.CommandHeader.Msg, true) != CFE_SUCCESS)
    {
        return false;
    }
    /* The app manages its tables between Software Bus receives. */
    OS_TaskDelay(750);
    if (CFE_SB_TransmitMsg(&activate.CommandHeader.Msg, true) != CFE_SUCCESS)
    {
        return false;
    }
    OS_TaskDelay(750);
    return true;
}

/** Activate the replacement table and verify both advertised destination patterns. */
static bool CheckActivatedRoute(CFE_SB_PipeId_t pipe)
{
    if (getenv("RUST_BPNODE_ROUTE_FILE") == NULL)
    {
        return true;
    }
    if (!ActivateRouteFile() || !CheckContactHousekeeping(pipe, CONTACT_STARTED, 62, SMOKE_UPDATED_ALTERNATE) ||
        !CheckNodeConfigHousekeeping(pipe, 61, 0))
    {
        return false;
    }
    CFE_ES_WriteToSysLog("RUST_BPNODE: activated route contact telemetry passed\n");
    return true;
}

#ifdef RUST_BPNODE_CONTACT_SMOKE
/** Compare the two delivery counters after successful local publication. */
static bool CheckDeliveryCounters(CFE_SB_PipeId_t pipe, uint32 adus, uint32 bundles, uint32 received)
{
    CFE_SB_Buffer_t *buffer;
    CFE_MSG_Size_t size;
    if (!SendCommand(BPNODE_SEND_NODE_MIB_COUNTERS_HK_CC) ||
        CFE_SB_ReceiveBuffer(&buffer, pipe, 3000) != CFE_SUCCESS ||
        CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS ||
        size != sizeof(BPNode_NodeMibCountersHkTlm_t))
    {
        return false;
    }
    const BPNode_NodeMibCountersHkTlm_t *packet = (const BPNode_NodeMibCountersHkTlm_t *)buffer;
    return packet->Payload.NodeCounters[ADU_COUNT_DELIVERED] == adus &&
           packet->Payload.NodeCounters[BUNDLE_COUNT_DELIVERED] == bundles &&
           packet->Payload.NodeCounters[BUNDLE_COUNT_RECEIVED] == received;
}
#endif

/** Publish the expected packet as a fixture for the external C source to ingest. */
static bool WriteLegacyFixture(const DeliveryFixture *adu)
{
    FILE *file = fopen("legacy-fixture.adu", "wb");
    bool written;
    if (file == NULL)
    {
        return false;
    }
    written = fwrite(adu, sizeof(*adu), 1, file) == 1;
    return fclose(file) == 0 && written;
}

/** Queue a distinct inbound fixture and verify the exact packet on a separate pipe. */
static bool CheckDelivery(void)
{
    CFE_SB_PipeId_t pipe;
    CFE_SB_Buffer_t *buffer;
    CFE_MSG_Size_t size;
    DeliveryFixture adu = {0};
    const CFE_SB_MsgId_t mid = CFE_SB_ValueToMsgId(RUST_BPNODE_DELIVERY_MID);

    return CFE_SB_CreatePipe(&pipe, 4, "RUST_BP_DELIVERY") == CFE_SUCCESS &&
           CFE_SB_Subscribe(mid, pipe) == CFE_SUCCESS &&
           BuildDeliveryFixture(&adu) &&
           (getenv("RUST_BPNODE_SMOKE_LEGACY_SOURCE") != NULL ? WriteLegacyFixture(&adu) : SendCommand(126)) &&
           CFE_SB_ReceiveBuffer(&buffer, pipe, 8000) == CFE_SUCCESS &&
           CFE_MSG_GetSize(&buffer->Msg, &size) == CFE_SUCCESS &&
           size == sizeof(adu) && memcmp(buffer, &adu, sizeof(adu)) == 0;
}
#endif

#if defined(RUST_BPNODE_DELIVERY_MID) && defined(RUST_BPNODE_ADU_MID) && !defined(RUST_BPNODE_CONTACT_SMOKE)
/** Verify rejected traffic is reported once without increasing accepted ingress. */
static bool CheckTcpclRejectionRates(CFE_SB_PipeId_t pipe)
{
    for (unsigned interval = 0; interval < 2; ++interval)
    {
        CFE_SB_Buffer_t *buffer;
        CFE_MSG_Size_t size;
        if (!SendCommand(BPNODE_SEND_NODE_MIB_REPORTS_HK_CC) ||
            CFE_SB_ReceiveBuffer(&buffer, pipe, 3000) != CFE_SUCCESS ||
            CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS ||
            size != sizeof(BPNode_NodeMibReportsHkTlm_t))
        {
            return false;
        }
        const BPNode_NodeMibReportsHkTlm_t *packet = (const BPNode_NodeMibReportsHkTlm_t *)buffer;
        const bool active = interval == 0;
        if ((packet->Payload.Rates[BUNDLE_INGRESS_REJECT_RATE_BITS_PER_SEC] != 0) != active ||
            (packet->Payload.Rates[BUNDLE_INGRESS_REJECT_RATE_BUNDLES_PER_SEC] != 0) != active ||
            packet->Payload.Rates[BUNDLE_INGRESS_RATE_BITS_PER_SEC] != 0 ||
            packet->Payload.Rates[BUNDLE_INGRESS_RATE_BUNDLES_PER_SEC] != 0 ||
            RustBpNode_Received() != 0)
        {
            return false;
        }
    }
    CFE_ES_WriteToSysLog("RUST_BPNODE: TCPCL rejection telemetry passed\n");
    return true;
}
#endif

/** Exercise the flight packet interface from a separate cFE application task. */
void RustBp_SmokeMain(void)
{
    CFE_SB_PipeId_t pipe;
    uint32 status = CFE_ES_RunStatus_APP_ERROR;

    const bool tcpcl = getenv("RUST_BPNODE_TCPCL_LOCAL_EID") != NULL &&
                       getenv("RUST_BPNODE_TCPCL_PEER_EID") != NULL;
#ifdef RUST_BPNODE_CONTACT_SMOKE
    int64 reportedInitMs = -1;
    uint64 previousUptimeMs = 0;
#endif
    uint64 local = 0;
    uint64 primary = 0;
    uint64 alternate = 0;
#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
    local = RUST_BPNODE_SOURCE;
    primary = RUST_BPNODE_DEST;
    alternate = RUST_BPNODE_ALT_DEST;
    if (getenv("RUST_BPNODE_ROUTE_FILE") != NULL)
    {
        local = 51;
        primary = 52;
        alternate = 53;
    }
#endif
    CFE_ES_WaitForStartupSync(5000);
#ifdef RUST_BPNODE_CONTACT_SMOKE
    if (getenv("RUST_BPNODE_SMOKE_RESTART") != NULL)
    {
        if (CFE_SB_CreatePipe(&pipe, 4, "RUST_BP_SMOKE") == CFE_SUCCESS &&
            CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BPNODE_NODE_MIB_REPORTS_HK_TLM_MID), pipe) == CFE_SUCCESS &&
            CheckNodeReportsHousekeeping(pipe, 0, 2, &reportedInitMs, 0, &previousUptimeMs, false, false, false)
#ifdef RUST_BPNODE_ADU_MID
            && CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BPNODE_NODE_MIB_COUNTERS_HK_TLM_MID), pipe) == CFE_SUCCESS
            && SendAdu(CFE_SB_ValueToMsgId(RUST_BPNODE_ADU_MID))
            && CheckGenerationCounters(pipe, 1, 0, 1)
            && SendErrorCounterReset(BPLIB_MAX_NUM_MIB_SETS)
            && CheckGenerationCounters(pipe, 1, 0, 1)
            && SendErrorCounterReset(0)
            && CheckGenerationCounters(pipe, 1, 0, 0)
            && CheckHousekeeping(pipe, 1, 0)
            && SendAdu(CFE_SB_ValueToMsgId(RUST_BPNODE_ADU_MID))
            && CheckGenerationCounters(pipe, 2, 0, 1)
            && SendCommand(BPNODE_RESET_BUNDLE_COUNTERS_CC)
            && CheckGenerationCounters(pipe, 0, 0, 0)
#endif
            )
        {
            CFE_ES_WriteToSysLog("RUST_BPNODE: restart counter telemetry passed\n");
            status = CFE_ES_RunStatus_APP_EXIT;
        }
        CFE_ES_ExitApp(status);
        return;
    }
#endif
    if (CFE_SB_CreatePipe(&pipe, 4, "RUST_BP_SMOKE") == CFE_SUCCESS &&
        CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BPNODE_NODE_MIB_COUNTERS_HK_TLM_MID), pipe) == CFE_SUCCESS &&
        CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BPNODE_CHANNEL_CONTACT_STAT_HK_TLM_MID), pipe) == CFE_SUCCESS &&
        CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BPNODE_STORAGE_HK_TLM_MID), pipe) == CFE_SUCCESS &&
        CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BPNODE_NODE_MIB_REPORTS_HK_TLM_MID), pipe) == CFE_SUCCESS &&
        CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BPNODE_NODE_MIB_CONFIG_HK_TLM_MID), pipe) == CFE_SUCCESS &&
#ifdef RUST_BPNODE_ADU_MID
#ifdef RUST_BPNODE_CONTACT_SMOKE
        CFE_SB_Subscribe(CFE_SB_ValueToMsgId(RUST_BPNODE_SEND_IND_MID), pipe) == CFE_SUCCESS &&
#endif
        SendAdu(CFE_SB_ValueToMsgId(RUST_BPNODE_ADU_MID)) &&
#ifdef RUST_BPNODE_ALT_ADU_MID
        SendAdu(CFE_SB_ValueToMsgId(RUST_BPNODE_ALT_ADU_MID)) &&
#endif
#endif
#if defined(RUST_BPNODE_CONTACT_SMOKE) && defined(RUST_BPNODE_ADU_MID) && defined(RUST_BPNODE_ALT_ADU_MID)
        CheckSendIndication(pipe, RUST_BPNODE_ADU_MID, local, 1) &&
        CheckSendIndication(pipe, RUST_BPNODE_ALT_ADU_MID, local, 2) &&
        CheckGenerationCounters(pipe, 2, 2, 0) &&
#endif
        (local == 0 || CheckNodeConfigHousekeeping(pipe, local, tcpcl ? 10u * 1024u * 1024u : 0u)) &&
        SendCommand(BPNODE_NOOP_CC) &&
        SendCommand(127) &&
        CheckHousekeeping(pipe, 1, 1) &&
        SendCommand(BPNODE_RESET_BUNDLE_COUNTERS_CC) &&
        CheckHousekeeping(pipe, 2, 1) &&
        SendCounterReset(BPLIB_AS_NODE_CNTR_INDICATOR, BUNDLE_AGENT_REJECTED_DIRECTIVE_COUNT) &&
        CheckHousekeeping(pipe, 3, 0) &&
        SendCounterReset(0, BUNDLE_AGENT_ACCEPTED_DIRECTIVE_COUNT) &&
        CheckHousekeeping(pipe, 3, 1) &&
        SendCounterReset(BPLIB_AS_NODE_CNTR_INDICATOR, BUNDLE_AGENT_ACCEPTED_DIRECTIVE_COUNT) &&
        CheckHousekeeping(pipe, 0, 1) &&
        SendCommand(BPNODE_VERIFY_BUNDLE_STORAGE_CC) &&
        SendCommand(BPNODE_INIT_BUNDLE_STORAGE_CC) &&
        CheckHousekeeping(pipe, 2, 1) &&
        SendCommand(BPNODE_VERIFY_BUNDLE_METADATA_CC) &&
        SendCommand(BPNODE_REBUILD_BUNDLE_METADATA_CC) &&
        CheckHousekeeping(pipe, 4, 1) &&
        SendCommand(BPNODE_CLEAR_VOLATILE_CC) &&
        SendCommand(BPNODE_RELOAD_SAVED_DATA_CC) &&
        CheckHousekeeping(pipe, 6, 1) &&
        SendCommand(BPNODE_PERFORM_SELF_TEST_CC) &&
        SendCommand(BPNODE_ADD_LATENCY_CC) && /* Header-only packet must be rejected. */
        CheckHousekeeping(pipe, 7, 2) &&
        SendAuthorizationCompatibilityCommands() &&
        SendCommand(BPNODE_ADD_AUTH_SOURCES_CC) && /* Missing the mission payload. */
        CheckHousekeeping(pipe, 9, 3) &&
        SendContactCommand(BPNODE_CONTACT_TEARDOWN_CC, 0) &&
        SendContactCommand(BPNODE_CONTACT_STOP_CC, 0) &&
        CheckContactHousekeeping(pipe, CONTACT_STOPPED, primary, alternate) &&
        CheckHousekeeping(pipe, 10, 4) &&
        SendContactCommand(BPNODE_CONTACT_TEARDOWN_CC, 0) &&
        CheckContactHousekeeping(pipe, CONTACT_TORN_DOWN, primary, alternate) &&
        SendContactCommand(BPNODE_CONTACT_START_CC, 0) &&
        CheckHousekeeping(pipe, 11, 5) &&
        SendContactCommand(BPNODE_CONTACT_SETUP_CC, 0) &&
        CheckContactHousekeeping(pipe, CONTACT_SETUP, primary, alternate) &&
        SendContactCommand(BPNODE_CONTACT_START_CC, 0) &&
        CheckContactHousekeeping(pipe, CONTACT_STARTED, primary, alternate) &&
        SendContactCommand(BPNODE_CONTACT_STOP_CC, 2) &&
        CheckHousekeeping(pipe, 13, 6) &&
        SendStorageCompatibilityCommands() &&
        CheckHousekeeping(pipe, 16, 6) &&
        SendCommand(BPNODE_REMOVE_STORAGE_ALLOCATION_CC) &&
        CheckHousekeeping(pipe, 16, 7) &&
        SendErrorCounterReset(BPLIB_MAX_NUM_MIB_SETS) &&
        SendCommand(BPNODE_RESET_ERROR_COUNTERS_CC) &&
        CheckHousekeeping(pipe, 16, 9) &&
        SendErrorCounterReset(BPLIB_MAX_NUM_MIB_SETS - 1) &&
        CheckHousekeeping(pipe, 17, 0) &&
        SendCommand(BPNODE_CLEAN_STORAGE_CC) &&
#if defined(RUST_BPNODE_CONTACT_SMOKE) && defined(RUST_BPNODE_ADU_MID) && defined(RUST_BPNODE_ALT_ADU_MID)
        CheckStorageHousekeeping(pipe, 2) &&
        CheckNodeReportsHousekeeping(pipe, 2, 1, &reportedInitMs, 0, &previousUptimeMs, true, false, false) &&
        CheckNodeReportsHousekeeping(pipe, 2, 1, &reportedInitMs, 0, &previousUptimeMs, false, false, false) &&
#else
        CheckStorageHousekeeping(pipe, 0) &&
#endif
        CheckHousekeeping(pipe, 18, 0) &&
        SendCommand(BPNODE_RESET_ALL_COUNTERS_CC) &&
        CheckHousekeeping(pipe, 0, 0) &&
        (!tcpcl || (SendBundleLimitCommand(local, 8192, local >> 32) &&
                    CheckNodeConfigHousekeeping(pipe, local, 8192) &&
                    SendBundleLimitCommand(local, 10u * 1024u * 1024u + 1u, local >> 32) &&
                    CheckNodeConfigHousekeeping(pipe, local, 8192) &&
                    CheckHousekeeping(pipe, 1, 1) &&
                    SendBundleLimitCommand(local, 4096, 1) &&
                    CheckNodeConfigHousekeeping(pipe, local, 8192) &&
                    CheckHousekeeping(pipe, 1, 2))))
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: Software Bus housekeeping smoke passed\n");
#if defined(RUST_BPNODE_DELIVERY_MID) && defined(RUST_BPNODE_ADU_MID)
        if (getenv("RUST_BPNODE_LISTEN") == NULL)
        {
            status = CFE_ES_RunStatus_APP_EXIT;
        }
#ifdef RUST_BPNODE_CONTACT_SMOKE
        else if (OS_TaskDelay(800) == OS_SUCCESS && SendCommand(125) &&
                 OS_TaskDelay(500) == OS_SUCCESS && SendCommand(124) &&
                 CheckActivatedRoute(pipe) && CheckDelivery() && CheckStorageHousekeeping(pipe, 0) && CheckNodeReportsHousekeeping(pipe, 0, 1, &reportedInitMs, 1000, &previousUptimeMs, false, true, true) &&
                 CheckNodeReportsHousekeeping(pipe, 0, 1, &reportedInitMs, 1000, &previousUptimeMs, false, false, false) &&
                 CheckDeliveryCounters(pipe, 1, 1, 3) &&
                 SendCounterReset(BPLIB_AS_NODE_CNTR_INDICATOR, BUNDLE_COUNT_DELIVERED) &&
                 CheckDeliveryCounters(pipe, 1, 0, 3) &&
                 SendCounterReset(BPLIB_AS_NODE_CNTR_INDICATOR, BUNDLE_COUNT_RECEIVED) &&
                 CheckDeliveryCounters(pipe, 1, 0, 0) &&
                 SendCommand(BPNODE_RESET_BUNDLE_COUNTERS_CC) &&
                 CheckDeliveryCounters(pipe, 0, 0, 0))
#else
        else if (getenv("RUST_BPNODE_SMOKE_REJECTION") != NULL)
        {
            if (OS_TaskDelay(1500) == OS_SUCCESS && CheckTcpclRejectionRates(pipe))
            {
                status = CFE_ES_RunStatus_APP_EXIT;
            }
        }
        else if (CheckActivatedRoute(pipe) && CheckDelivery())
#endif
        {
            CFE_ES_WriteToSysLog("RUST_BPNODE: Software Bus delivery smoke passed\n");
            status = CFE_ES_RunStatus_APP_EXIT;
        }
#else
        status = CFE_ES_RunStatus_APP_EXIT;
#endif
    }
    CFE_ES_ExitApp(status);
}
#endif
