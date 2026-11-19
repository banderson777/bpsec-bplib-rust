/* Verify a BPv7 fixture over the legacy BPLib STCP implementation. */
#include "bplib_tcp_cla.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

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
