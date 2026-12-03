#include "cfs_bpnode_route.h"
#include "cfe_tbl_filedef.h"

const RustBpNode_Route_t RustBpNodeRoute = {RUST_BPNODE_SOURCE, RUST_BPNODE_DEST, RUST_BPNODE_ALT_DEST};

CFE_TBL_FILEDEF(RustBpNodeRoute, RUST_BPNODE.Route, Rust BPNode route, rust_bp_route.tbl)
