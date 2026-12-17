"""Time synchronous SQLite work in the calling worker, in scratch copies only."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
sqlite = root / "sql/sqlite3/sqlite3.c"
source = sqlite.read_text()


def edit(marker, replacement):
    global source
    if source.count(marker) != 1:
        raise ValueError(marker)
    source = source.replace(marker, replacement)


# Instrument only the WAL frame writer, excluding checkpoint and DB syncs.
marker = "typedef struct WalWriter {"
edit(marker, r"""
/* Worker-local totals avoid attributing a concurrent ingress commit to egress.
 * Count/time pairs: writer, commit, checkpoint, writer busy, commit sync. */
static _Thread_local unsigned long long costs[10];
static _Thread_local int bench_writer, bench_commit;
static long long bench_us(void);
static int bench_sync(sqlite3_file *file, int flags){
  if( !bench_commit ) return sqlite3OsSync(file,flags);
  long long start = bench_us();
  int rc = sqlite3OsSync(file,flags);
  costs[8]++;
  costs[9] += bench_us()-start;
  return rc;
}
void bp_bench_snapshot(unsigned long long *out){
  memcpy(out, costs, sizeof costs);
}
""" + marker)
for args in ("p->pFd, WAL_SYNC_FLAGS(p->syncFlags)",
             "pWal->pWalFd, CKPT_SYNC_FLAGS(sync_flags)",
             "w.pFd, WAL_SYNC_FLAGS(sync_flags)"):
    # The checkpoint uses the same flags as the WAL header. Scope the edit.
    start = source.index(marker)
    end = source.index("static void bench_log(", start)
    call = f"sqlite3OsSync({args})"
    if source[start:end].count(call) != 1:
        raise ValueError(call)
    source = source[:start] + source[start:].replace(call, f"bench_sync({args})", 1)
call = "rc = walFrames(pWal, szPage, pList, nTruncate, isCommit, sync_flags);"
edit(call, "bench_commit = isCommit;\n    " + call + "\n    bench_commit = 0;")
call = "int result = btreeBeginTrans(p,wrflag,pSchemaVersion);"
edit(call, "bench_writer = wrflag;\n    " + call + "\n    bench_writer = 0;")
call = "rc = p->xBusyHandler(p->pBusyArg, p->nBusy);"
edit(call, """long long start = bench_writer ? bench_us() : 0;
  """ + call + """
  if( bench_writer ){
    costs[6]++;
    costs[7] += bench_us()-start;
  }""")
marker = "  const char *base = path ? strrchr(path,'/') : 0;"
edit(marker, r"""
  int slot = !strcmp(phase,"writer") ? 0 : !strcmp(phase,"commit") ? 2 : 4;
  costs[slot]++;
  costs[slot+1] += bench_us()-start;
""" + marker)
sqlite.write_text(source)

trace = root / "trace.py"
marker = '        probe(phase, peer, &[], operation)'
assert trace.read_text().count(marker) == 1
with trace.open("a") as out:
    out.write("""
marker = '/// Pair the exact transmitted wire with the peer commit on one host.'
replace(marker, '''#[cfg(feature = "tcpcl")]
fn snapshot() -> [u64;10] {
    extern "C" { fn bp_bench_snapshot(out: *mut u64); }
    let mut data = [0u64;10];
    // SAFETY: the benchmark helper copies ten 64-bit counters and retains no pointer.
    unsafe { bp_bench_snapshot(data.as_mut_ptr()); }
    data
}

''' + marker)
marker = '    let clock = Instant::now();\\n    let result = op();'
replace(marker, '''    let admission = phase == "commit" &&
        matches!(peer, "ipn:10.0" | "ipn:11.0" | "ipn:12.0" | "ipn:13.0");
    let before = admission.then(snapshot);
''' + marker)
marker = '    eprintln!("ACK_SPAN '
replace(marker, '''    if let Some(before) = before {
        let mut delta = snapshot();
        for i in 0..delta.len() { delta[i] -= before[i]; }
        eprintln!("ADMIT_COST {} {:x} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            peer, digest, start, us, result.is_ok(), delta[0],delta[1],delta[2],
            delta[3],delta[4],delta[5],delta[6],delta[7],delta[8],delta[9]);
    }
''' + marker)
replace('        probe(phase, peer, &[], operation)', '''        if !matches!(phase, "arm" | "ccs_apply") {
            return probe(phase, peer, &[], operation);
        }
        probe(phase, peer, &[], || {
            let before = snapshot();
            let clock = Instant::now();
            let result = operation();
            let elapsed = clock.elapsed().as_micros();
            let mut delta = snapshot();
            for i in 0..6 { delta[i] -= before[i]; }
            eprintln!("TX_COST {} {} {} {} {} {} {} {} {} {}", phase, peer,
                result.is_ok(), elapsed, delta[0],delta[1],delta[2],delta[3],delta[4],delta[5]);
            result
        })''')
path.write_text(code)
""")
