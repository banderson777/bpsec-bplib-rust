/* Verify a BPv7 fixture over the legacy BPLib STCP implementation. */
#include "bplib_tcp_cla.h"
#include "bplib_cbor_internal.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

/** Supply the fixture's bounded input limit without starting a BPLib node. */
uint32_t BPLib_NC_GetNodeConfigValue(BPLib_NC_Config_t config)
{
    return config == PARAM_SET_MAX_BUNDLE_LENGTH ? 1024 : 0;
}

/** The two-block fixture uses no extension storage. Reject any allocation. */
BPLib_MEM_Block_t *BPLib_MEM_BlockAlloc(BPLib_MEM_Pool_t *pool, size_t size)
{
    (void)pool;
    (void)size;
    return NULL;
}

/** Verify the legacy decoder's endpoint and payload metadata against the fixture. */
static bool decode_fixture(unsigned char *wire, size_t length)
{
    BPLib_Bundle_t bundle = {0};
    if (BPLib_CBOR_DecodeBundle(NULL, wire, length, &bundle) != BPLIB_SUCCESS)
        return false;
    const BPLib_CanBlockHeader_t *payload = &bundle.blocks.PayloadHeader;
    return bundle.blocks.PrimaryBlock.DestEID.Node == 1 &&
           bundle.blocks.PrimaryBlock.DestEID.Service == 2 &&
           bundle.blocks.PrimaryBlock.SrcEID.Node == 2 &&
           bundle.blocks.PrimaryBlock.SrcEID.Service == 1 &&
           payload->DataSize == 35 && payload->DataOffsetStart <= length &&
           payload->DataSize <= length - payload->DataOffsetStart &&
           memcmp(wire + payload->DataOffsetStart,
                  "Ready to generate a 32-byte payload", 35) == 0;
}

/** Read the reference bundle and exchange it with one loopback client. */
int main(int argc, char **argv)
{
    unsigned char expected[1024], received[sizeof(expected)];
    if (argc != 2)
        return 2;

    FILE *fixture = fopen(argv[1], "rb");
    if (!fixture)
        return 1;
    size_t length = fread(expected, 1, sizeof(expected), fixture);
    bool valid = length > 0 && feof(fixture) && !ferror(fixture);
    fclose(fixture);
    if (!valid)
        return 1;

    BPLib_CRC_Init();
    BPLib_TCPCLA_t cla;
    if (BPLib_TCPCLA_Init(&cla, sizeof(received), 0) != BPLIB_SUCCESS)
        return 1;

    int result = 1;
    if (BPLib_TCPCLA_Listen(&cla, "127.0.0.1", 0, 1) == BPLIB_SUCCESS)
    {
        struct sockaddr_in local;
        socklen_t address_length = sizeof(local);
        if (getsockname((int)cla.ListenFd, (struct sockaddr *)&local, &address_length) == 0)
        {
            printf("127.0.0.1:%u\n", (unsigned)ntohs(local.sin_port));
            fflush(stdout);
            size_t received_length = 0;
            if (BPLib_TCPCLA_Accept(&cla, 10000) == BPLIB_SUCCESS &&
                BPLib_TCPCLA_Receive(&cla, received, sizeof(received), &received_length, 2000) == BPLIB_SUCCESS &&
                received_length == length && memcmp(expected, received, length) == 0 &&
                decode_fixture(received, received_length) &&
                BPLib_TCPCLA_Send(&cla, expected, length, 2000) == BPLIB_SUCCESS)
            {
                puts("STCP peer verified request and sent response");
                result = 0;
            }
        }
    }
    BPLib_TCPCLA_Destroy(&cla);
    return result;
}
