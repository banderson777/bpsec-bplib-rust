/* cFE owns the application lifecycle. Keep task exit on the C side of the ABI. */
#include "cfe.h"
#include <stdint.h>

extern int32_t RustStcp_AppStep(void);

/** Run one Rust work step on the cFE application task, then exit via ES. */
void RustStcp_AppMain(void)
{
    uint32 RunStatus = CFE_ES_RunStatus_APP_RUN;

    if (CFE_ES_RunLoop(&RunStatus))
    {
        if (RustStcp_AppStep() == 0)
        {
            CFE_ES_WriteToSysLog("RUST_STCP_APP: STCP loopback exchange passed on cFE application task\n");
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
