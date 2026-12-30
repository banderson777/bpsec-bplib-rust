/* SPDX-License-Identifier: Apache-2.0
 * Independent cFE test app. Only check_cfs_epp.py loads this module.
 * One application message follows the same MID across two Software Buses.
 */
#include "cfe.h"
#include <stdlib.h>
#include <string.h>

/* Keep the simulated bus and packet state for an adapter test. */
typedef struct
{
    CFE_MSG_CommandHeader_t Header;
    uint8 Data[1024];
} EppFixture_t;

/** Generate three identifiable messages or verify their complete application
 * data in any order. A duplicate, timeout or short indication fails the test. */
static bool ExerciseBus(bool producer)
{
    CFE_SB_PipeId_t pipe;
    CFE_SB_MsgId_t mid = CFE_SB_ValueToMsgId(0x19F0);
    EppFixture_t packet = {0};
    unsigned seen = 0;
    if (producer)
    {
        if (CFE_MSG_Init(&packet.Header.Msg, mid, sizeof(packet)) != CFE_SUCCESS)
        {
            return false;
        }
    }
    else
    {
        if (CFE_SB_CreatePipe(&pipe, 8, "EPP_TEST") != CFE_SUCCESS ||
            CFE_SB_Subscribe(mid, pipe) != CFE_SUCCESS)
        {
            return false;
        }
        CFE_ES_WriteToSysLog("EPP test subscriber ready\n");
    }
    for (unsigned i = 0; i < 3; ++i)
    {
        if (producer)
        {
            memset(packet.Data, i + 1, sizeof(packet.Data));
            if (CFE_SB_TransmitMsg(&packet.Header.Msg, true) != CFE_SUCCESS)
            {
                return false;
            }
        }
        else
        {
            CFE_SB_Buffer_t *buffer;
            CFE_MSG_Size_t size;
            if (CFE_SB_ReceiveBuffer(&buffer, pipe, 25000) != CFE_SUCCESS ||
                CFE_MSG_GetSize(&buffer->Msg, &size) != CFE_SUCCESS || size != sizeof(packet))
            {
                return false;
            }
            memcpy(&packet, buffer, sizeof(packet));
            unsigned id = packet.Data[0];
            if (id < 1 || id > 3 || (seen & (1u << id)))
            {
                return false;
            }
            seen |= 1u << id;
            for (size_t j = 0; j < sizeof(packet.Data); ++j)
            {
                if (packet.Data[j] != id)
                {
                    return false;
                }
            }
        }
    }
    return producer || seen == 14;
}

/** Wait for cFE initialization. Report success only after all three messages. */
void EppBusTest_Main(void)
{
    /* Both protected packet profiles use the identical application fixture. */
    const char *role = getenv("RUST_BPNODE_LTP_ROLE");
    if (role == NULL)
    {
        role = getenv("RUST_BPNODE_EPP_ROLE");
    }
    CFE_ES_WaitForStartupSync(5000);
    if (role != NULL && ExerciseBus(strcmp(role, "source") == 0))
    {
        CFE_ES_WriteToSysLog("EPP test completed three messages\n");
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_EXIT);
    }
    else
    {
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_ERROR);
    }
}
