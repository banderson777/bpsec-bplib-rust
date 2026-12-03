#ifndef RUST_BPNODE_ROUTE_H
#define RUST_BPNODE_ROUTE_H

#include <stdint.h>

/** Payload layout shared by the Rust BPNode shim and cFE table-file generator. */
typedef struct
{
    uint64_t LocalNode;
    uint64_t DestinationNode;
    uint64_t AlternateDestinationNode;
} RustBpNode_Route_t;

#ifndef RUST_BPNODE_ALT_DEST
#define RUST_BPNODE_ALT_DEST 0
#endif

#endif
