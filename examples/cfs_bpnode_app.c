/* Keep mission packet types and cFE Software Bus calls on the C side of the ABI. */
#include "cfe.h"
#include "cfs_bpnode_route.h"
#include <stdlib.h>
#include <string.h>
#include "bpnode_msg.h"
#include "bpnode_msgids.h"
#include "bpnode_fcncodes.h"
#ifdef RUST_BPNODE_SMOKE
#include <stdio.h>
#include "cfe_tbl_msg.h"
#include "cfe_tbl_msgids.h"
#include "cfe_tbl_fcncodes.h"
#endif

extern void RustBpNode_SetContacts(uint32 mask);
extern void RustBpNode_SetSchedule(uint64 primary_start, uint64 primary_end,
                                   uint64 alternate_start, uint64 alternate_end);
#ifdef RUST_BPNODE_CONTACT_SMOKE
extern uint64 RustBpNode_DtnNow(void);
#endif
extern bool RustBpNode_StartEgress(void);
extern void RustBpNode_StopEgress(void);
extern uint32 RustBpNode_Forwarded(void);
extern uint32 RustBpNode_Expired(void);
extern bool RustBpNode_Dispatch(uint32 command);
extern uint64 RustBpNode_Directives(void);
extern int64 RustBpNode_Correlation(bool valid, int64 host_ms, int64 monotonic_ms,
                                    int64 epoch_year, int64 epoch_day, int64 epoch_time_ms);

#ifdef RUST_BPNODE_ADU_MID
extern bool RustBpNode_Admit(const uint8 *data, size_t len, uint64 source, uint64 dest);
#endif

#ifdef RUST_BPNODE_DELIVERY_MID
extern bool RustBpNode_StartIngress(void);
extern void RustBpNode_StopIngress(void);
extern int32 RustBpNode_Deliver(uint64 node, int32 (*publish)(const uint8 *, size_t));

/** Publish only complete Software Bus packets with the configured delivery message ID. */
static int32 PublishAdu(const uint8 *data, size_t length)
{
    CFE_SB_Buffer_t buffer = {0};
    CFE_MSG_Size_t size;
    CFE_SB_MsgId_t mid;
    if (length < sizeof(CFE_MSG_Message_t) || length > sizeof(buffer))
    {
        return -1;
    }
    memcpy(&buffer, data, length);
    if (CFE_MSG_GetSize(&buffer.Msg, &size) != CFE_SUCCESS || size != length ||
        CFE_MSG_GetMsgId(&buffer.Msg, &mid) != CFE_SUCCESS ||
        !CFE_SB_MsgId_Equal(mid, CFE_SB_ValueToMsgId(RUST_BPNODE_DELIVERY_MID)))
    {
        return -1;
    }
    return CFE_SB_TransmitMsg(&buffer.Msg, false) == CFE_SUCCESS ? 1 : 0;
}
#endif

#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
/** Reject unassigned local and destination IPN node numbers. */
static int32 ValidateRoute(void *data)
{
    const RustBpNode_Route_t *route = data;
#ifdef RUST_BPNODE_ALT_ADU_MID
    if (route->AlternateDestinationNode == 0)
    {
        return -1;
    }
#endif
    return route->LocalNode != 0 && route->DestinationNode != 0 ? CFE_SUCCESS : -1;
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
        return CFE_TBL_ReleaseAddress(table);
    }
    return status;
}
#endif

#if defined(RUST_BPNODE_SMOKE) && defined(RUST_BPNODE_DELIVERY_MID) && defined(RUST_BPNODE_ADU_MID)
/** Build the exact inbound packet expected by the smoke subscriber. */
static bool BuildDeliveryFixture(CFE_MSG_CommandHeader_t *adu)
{
    return CFE_MSG_Init(&adu->Msg, CFE_SB_ValueToMsgId(RUST_BPNODE_DELIVERY_MID), sizeof(*adu)) == CFE_SUCCESS &&
           CFE_MSG_SetFcnCode(&adu->Msg, 17) == CFE_SUCCESS;
}

/** Exercise table replacement before seeding a bundle addressed to the new local node. */
static bool SeedDeliveryFixture(const CFE_MSG_Message_t *message, CFE_TBL_Handle_t table, RustBpNode_Route_t *route)
{
    CFE_MSG_FcnCode_t code;
    CFE_MSG_CommandHeader_t adu = {0};
    const RustBpNode_Route_t before = *route;
    const RustBpNode_Route_t invalid = {0, 78, before.AlternateDestinationNode};
    const RustBpNode_Route_t replacement = {77, 78, before.AlternateDestinationNode};
    if (CFE_MSG_GetFcnCode(message, &code) != CFE_SUCCESS || code != 126)
    {
        return false;
    }
    if (getenv("RUST_BPNODE_ROUTE_FILE") != NULL &&
        (before.LocalNode != 61 || before.DestinationNode != 62 || before.AlternateDestinationNode != 63))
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
        default:
            return 3;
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

/** Accept only the primary and alternate contact enable bits. */
static int32 ValidateContacts(void *data)
{
    return *(const uint32 *)data <= 3 ? CFE_SUCCESS : -1;
}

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
#ifdef RUST_BPNODE_CONTACT_SMOKE
    const uint32 default_contacts = 0;
#else
    const uint32 default_contacts = 3;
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
    RustBpNode_SetContacts(contacts);
    if (!RustBpNode_StartEgress())
    {
        CFE_ES_WriteToSysLog("RUST_BPNODE: egress initialization failed\n");
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_ERROR);
        return;
    }
#ifdef RUST_BPNODE_DELIVERY_MID
    if (!RustBpNode_StartIngress())
    {
        RustBpNode_StopEgress();
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_ERROR);
        return;
    }
#endif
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
        RustBpNode_SetContacts(contacts);
#if defined(RUST_BPNODE_ADU_MID) || defined(RUST_BPNODE_DELIVERY_MID)
        CFE_TBL_Manage(route_table);
        if (ReadRoute(route_table, &route) != CFE_SUCCESS)
        {
            status = CFE_ES_RunStatus_APP_ERROR;
            break;
        }
#endif
#ifdef RUST_BPNODE_DELIVERY_MID
        if (RustBpNode_Deliver(route.LocalNode, PublishAdu) == 1 &&
            telemetry.Payload.NodeCounters[ADU_COUNT_DELIVERED] != UINT32_MAX)
        {
            ++telemetry.Payload.NodeCounters[ADU_COUNT_DELIVERED];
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
                if (CFE_MSG_GetSize(&buffer->Msg, &size) == CFE_SUCCESS &&
                    size <= sizeof(*buffer) &&
                    RustBpNode_Admit((const uint8 *)buffer, size, route.LocalNode, destination))
                {
#ifdef RUST_BPNODE_SMOKE
                    CFE_ES_WriteToSysLog("RUST_BPNODE: ADU queued for IPN node %llu\n",
                                         (unsigned long long)destination);
#endif
                    if (telemetry.Payload.NodeCounters[ADU_COUNT_RECEIVED] != UINT32_MAX)
                    {
                        ++telemetry.Payload.NodeCounters[ADU_COUNT_RECEIVED];
                    }
                }
                else
                {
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
            if (command == 1)
            {
                telemetry.Payload.NodeCounters[ADU_COUNT_RECEIVED] = 0;
                telemetry.Payload.NodeCounters[ADU_COUNT_DELIVERED] = 0;
            }
            if (RustBpNode_Dispatch(command))
            {
                const uint64 counters = RustBpNode_Directives();
                const CFE_TIME_SysTime_t tai = CFE_TIME_GetTAI();
                const bool clock_valid = CFE_TIME_GetClockState() == CFE_TIME_ClockState_VALID;
                const int64 epoch_time_ms = ((CFE_MISSION_TIME_EPOCH_HOUR * 60 +
                    CFE_MISSION_TIME_EPOCH_MINUTE) * 60 + CFE_MISSION_TIME_EPOCH_SECOND) * 1000 +
                    CFE_MISSION_TIME_EPOCH_MICROS / 1000;
                OS_time_t now;
                CFE_PSP_GetTime(&now);
                telemetry.Payload.MonotonicTime = (int64)OS_TimeGetTotalMilliseconds(now);
                telemetry.Payload.CorrelationFactor = RustBpNode_Correlation(
                    clock_valid, (int64)tai.Seconds * 1000 + CFE_TIME_Sub2MicroSecs(tai.Subseconds) / 1000,
                    telemetry.Payload.MonotonicTime, CFE_MISSION_TIME_EPOCH_YEAR,
                    CFE_MISSION_TIME_EPOCH_DAY, epoch_time_ms);
                telemetry.Payload.NodeCounters[BUNDLE_AGENT_ACCEPTED_DIRECTIVE_COUNT] = (uint32)(counters >> 32);
                telemetry.Payload.NodeCounters[BUNDLE_AGENT_REJECTED_DIRECTIVE_COUNT] = (uint32)counters;
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_FORWARDED] = RustBpNode_Forwarded();
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_DELETED_EXPIRED] = RustBpNode_Expired();
                telemetry.Payload.NodeCounters[BUNDLE_COUNT_DELETED] =
                    telemetry.Payload.NodeCounters[BUNDLE_COUNT_DELETED_EXPIRED];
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

#ifdef RUST_BPNODE_ADU_MID
/** Send a minimal Software Bus ADU through the configured ingress subscription. */
static bool SendAdu(CFE_SB_MsgId_t mid)
{
    CFE_MSG_CommandHeader_t adu = {0};
    return CFE_MSG_Init(&adu.Msg, mid, sizeof(adu)) == CFE_SUCCESS &&
           CFE_SB_TransmitMsg(&adu.Msg, true) == CFE_SUCCESS;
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

/** Publish the expected packet as a fixture for the external C source to ingest. */
static bool WriteLegacyFixture(const CFE_MSG_CommandHeader_t *adu)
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
    CFE_MSG_CommandHeader_t adu = {0};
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

/** Exercise the flight packet interface from a separate cFE application task. */
void RustBp_SmokeMain(void)
{
    CFE_SB_PipeId_t pipe;
    uint32 status = CFE_ES_RunStatus_APP_ERROR;

    CFE_ES_WaitForStartupSync(5000);
    if (CFE_SB_CreatePipe(&pipe, 4, "RUST_BP_SMOKE") == CFE_SUCCESS &&
        CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BPNODE_NODE_MIB_COUNTERS_HK_TLM_MID), pipe) == CFE_SUCCESS &&
#ifdef RUST_BPNODE_ADU_MID
        SendAdu(CFE_SB_ValueToMsgId(RUST_BPNODE_ADU_MID)) &&
#ifdef RUST_BPNODE_ALT_ADU_MID
        SendAdu(CFE_SB_ValueToMsgId(RUST_BPNODE_ALT_ADU_MID)) &&
#endif
#endif
        SendCommand(BPNODE_NOOP_CC) &&
        SendCommand(127) &&
        CheckHousekeeping(pipe, 1, 1) &&
        SendCommand(BPNODE_RESET_ALL_COUNTERS_CC) &&
        CheckHousekeeping(pipe, 0, 0))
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
                 (getenv("RUST_BPNODE_ROUTE_FILE") == NULL || ActivateRouteFile()) && CheckDelivery())
#else
        else if ((getenv("RUST_BPNODE_ROUTE_FILE") == NULL || ActivateRouteFile()) && CheckDelivery())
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
