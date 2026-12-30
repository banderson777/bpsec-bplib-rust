/* cFE owns the application lifecycle. Keep task exit on the C side of the ABI. */
#include "cfe.h"
#include <stdint.h>
#include <stdlib.h>

/* Advance the Rust STCP application by one cFS step. */
extern int32_t RustStcp_AppStep(void);

/** Run one Rust work step on the cFE application task, then exit via ES. */
void RustStcp_AppMain(void)
{
    uint32 RunStatus = CFE_ES_RunStatus_APP_RUN;

    if (CFE_ES_RunLoop(&RunStatus))
    {
        if (RustStcp_AppStep() == 0)
        {
            if (getenv("RUST_BPSEC_REPORT_PORT") != NULL)
            {
                CFE_ES_WriteToSysLog("RUST_STCP_APP: report collector session completed\n");
            }
            else if (getenv("RUST_BPSEC_RELAY_STORE") != NULL)
            {
                CFE_ES_WriteToSysLog("RUST_STCP_APP: Rust relay completed on cFE application task\n");
            }
            else if (getenv("RUST_BPSEC_BIB_ROLE") != NULL)
            {
                CFE_ES_WriteToSysLog("RUST_STCP_APP: BIB exchange completed on cFE application task\n");
            }
            else if (getenv("RUST_BPSEC_SOURCE_DIR") != NULL)
            {
                CFE_ES_WriteToSysLog("RUST_STCP_APP: protected source completed on cFE application task\n");
            }
            else if (getenv("RUST_TCPCL_RELAY_PORT_BASE") != NULL)
            {
                CFE_ES_WriteToSysLog("RUST_STCP_APP: TCPCLv4 relay check passed on cFE application task\n");
            }
            else
            {
                CFE_ES_WriteToSysLog("RUST_STCP_APP: STCP loopback exchange passed on cFE application task\n");
            }
            RunStatus = CFE_ES_RunStatus_APP_EXIT;
        }
        else
        {
            CFE_ES_WriteToSysLog("RUST_STCP_APP: Rust work step failed\n");
            RunStatus = CFE_ES_RunStatus_APP_ERROR;
        }
    }
    CFE_ES_ExitApp(RunStatus);
}
