"""Add private WAL lock intervals to the disposable Linux timing builds."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
sqlite = root / "sql/sqlite3/sqlite3.c"
source = sqlite.read_text()


def edit(old, new):
    global source
    if source.count(old) != 1:
        raise ValueError(old)
    source = source.replace(old, new)


# Wal objects are zero-initialized. Record the interval strictly inside the
# successful OS lock/unlock calls. Emit the record only after releasing it.
edit("struct Wal {", """struct Wal {
  long long bp_since, bp_frame_bytes;""")
marker = "static int walLockExclusive(Wal *pWal, int lockIdx, int n){"
edit(marker, r'''
#include <stdio.h>
#include <pthread.h>
static long long bench_us(void);
static _Thread_local int bp_role;
static _Thread_local unsigned long long bp_ticket;
static _Thread_local long long bp_start;
static FILE *bp_log;
static pthread_once_t bp_once = PTHREAD_ONCE_INIT;
static void bp_open(void){
  if( getenv("BP_WRITER_TRACE") ){
    bp_log = fopen("writers.log", "a");
    if( !bp_log ) abort();
  }
}
static void bp_event(const char *kind, long long begin, long long end, long long bytes){
  pthread_once(&bp_once, bp_open);
  if( bp_log && fprintf(bp_log,"%s %d %llu %lld %lld %lld\n",
      kind,bp_role,bp_ticket,begin,end,bytes)<0 ) abort();
}
void bp_writer_scope(int role, unsigned long long ticket){
  if( bp_role==1 ) bp_event("admit",bp_start,bench_us(),0);
  bp_role = role;
  bp_ticket = ticket;
  bp_start = bench_us();
}
static int bp_inbox(Wal *wal){
  const char *base = strrchr(wal->zWalName,'/');
  return strcmp(base ? base+1 : wal->zWalName,"rust-bpnode-in.db-wal")==0;
}
''' + marker)
marker = "                        SQLITE_SHM_LOCK | SQLITE_SHM_EXCLUSIVE);"
edit(marker, marker + """
  if( lockIdx==WAL_WRITE_LOCK && bp_inbox(pWal) ){
    if( rc==SQLITE_OK ){
      pWal->bp_since = bench_us();
      pWal->bp_frame_bytes = 0;
    }else if( (rc & 255)==SQLITE_BUSY && bp_role==1 ){
      long long now = bench_us();
      bp_event("miss",now,now,0);
    }
  }""")
marker = "  (void)sqlite3OsShmLock(pWal->pDbFd, lockIdx, n,"
edit(marker, """  long long stop = lockIdx==WAL_WRITE_LOCK && pWal->bp_since ? bench_us() : 0;
""" + marker)
marker = "                         SQLITE_SHM_UNLOCK | SQLITE_SHM_EXCLUSIVE);"
edit(marker, marker + """
  if( stop ){
    bp_event("hold",pWal->bp_since,stop,pWal->bp_frame_bytes);
    pWal->bp_since = 0;
  }""")
marker = "  if( iOffset<p->iSyncPoint && iOffset+iAmt>=p->iSyncPoint ){"
edit(marker, "  p->pWal->bp_frame_bytes += iAmt;\n" + marker)
for index, kind in ((7, "busy"), (9, "sync")):
    marker = f"costs[{index}] += bench_us()-start;"
    edit(marker, f'''long long stop = bench_us();
    costs[{index}] += stop-start;
    if( bp_role==1 ) bp_event("{kind}",start,stop,0);''')
marker = "costs[slot+1] += bench_us()-start;"
edit(marker, """long long stop = bench_us();
  costs[slot+1] += stop-start;
  if( slot==4 && bp_role==1 ) bp_event("checkpoint",start,stop,0);""")
sqlite.write_text(source)

# Keep the roles around the actual Rust operations. The separate outbox
# transaction in flush_native_handoffs is excluded by the WAL filename.
with (root / "trace.py").open("a") as out:
    out.write(r"""
marker = 'fn snapshot() -> [u64;10] {'
replace(marker, '''fn with_writer<T>(role: i32, ticket: u64, op: impl FnOnce() -> T) -> T {
    extern "C" { fn bp_writer_scope(role: i32, ticket: u64); }
    // SAFETY: only scalar values pass to the worker-local benchmark helper.
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) { unsafe { bp_writer_scope(0, 0); } }
    }
    unsafe { bp_writer_scope(role, ticket); }
    let _reset = Reset;
    op()
}

#[cfg(feature = "tcpcl")]
''' + marker)
replace('    let result = op();', '''    let result = if admission {
        with_writer(1, start as u64, op)
    } else { op() };''')
replace('if flush_native_handoffs(input, &output)? {',
        'if with_writer(2, 0, || flush_native_handoffs(input, &output))? {')
replace('input\n                                .prune_transit_history(&output)',
        'with_writer(3, 0, || input.prune_transit_history(&output))')
path.write_text(code)
""")
