/* Local TCPCLv4 differential fixture. Use only in a private socket pair.
 * No cFE, storage policy or custody machinery participates in this test. */
#include "bplib_tcp_cla.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Start after negotiation with the same limits as the C integration tests.
 * Return the scripted peer's descriptor. The CLA owns the other endpoint. */
static int attach(BPLib_TCPCLA_t *cla)
{
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    assert(BPLib_TCPCLA_InitConfig(cla, 64, 0, BPLib_TCPCLA_TCPCLV4,
                                  "ipn:1.0", 4, 64, 0) == BPLIB_SUCCESS);
    assert(BPLib_TCPCLA_Attach(cla, fd[0]) == BPLIB_SUCCESS);
    cla->SessionReady = true;
    return fd[1];
}

/* Observe whether a three-byte one-segment send completes. All cases
 * acknowledge transfer ID 1. The byte count control isolates flag handling. */
static void ack(unsigned flags, unsigned bytes)
{
    BPLib_TCPCLA_t cla;
    int peer = attach(&cla);
    unsigned char msg[18] = {2, flags};
    msg[9] = 1;
    msg[17] = bytes;
    assert(write(peer, msg, sizeof(msg)) == sizeof(msg));
    int status = BPLib_TCPCLA_Send(&cla, "DTN", 3, 500);
    printf("ack flags=%02x bytes=%u status=%d open=%d\n", flags, bytes,
           status, cla.SocketFd != BPLIB_INVALID_SOCKET);
    if (flags == 3) assert((status == BPLIB_SUCCESS) == (bytes == 3));
    BPLib_TCPCLA_Destroy(&cla);
    close(peer);
}

/* Feed one segment, optionally with a private-use extension. Report the
 * local result, socket state and actual reply rather than inferring a refusal
 * from a receive failure. Bytes after the header contain only the word DTN. */
static void segment(unsigned flags, int critical)
{
    BPLib_TCPCLA_t cla;
    int peer = attach(&cla);
    unsigned char msg[32] = {1, flags};
    unsigned char reply[18] = {0}, out[64];
    size_t pos = 14, len = 0;
    msg[9] = 1;
    if (critical >= 0) {
        const unsigned char item[] = {critical, 0xff, 0xfe, 0, 1, 88};
        msg[13] = sizeof(item);
        memcpy(msg + pos, item, sizeof(item));
        pos += sizeof(item);
    }
    pos += 8;
    msg[pos - 1] = 3;
    memcpy(msg + pos, "DTN", 3);
    assert(write(peer, msg, pos + 3) == (ssize_t)(pos + 3));
    int status = BPLib_TCPCLA_Receive(&cla, out, sizeof(out), &len, 500);
    ssize_t received = recv(peer, reply, sizeof(reply), MSG_DONTWAIT);
    printf("segment flags=%02x critical=%d status=%d open=%d reply=%d\n",
           flags, critical, status, cla.SocketFd != BPLIB_INVALID_SOCKET,
           received > 0 ? reply[0] : -1);
    if (flags == 3 && critical < 0) {
        assert(status == BPLIB_SUCCESS && len == 3 && !memcmp(out, "DTN", 3));
        assert(received == 18 && reply[0] == 2 && reply[1] == flags);
    }
    BPLib_TCPCLA_Destroy(&cla);
    close(peer);
}

/* RFC 9174 sections 5.2.2, 5.2.3 and 5.2.5. Do not freeze a known
 * discrepancy into a required result. Positive and length controls must pass. */
int main(void)
{
    ack(3, 3);
    ack(3, 2);
    ack(0, 3);
    ack(1, 3);
    ack(2, 3);
    ack(0x83, 3);
    segment(3, -1);
    segment(0x83, -1);
    segment(3, 0);
    segment(3, 1);
    return 0;
}
