"""Time synchronous SQLite work in the calling LEO worker, in scratch copies only."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
sqlite = root / "sql/sqlite3/sqlite3.c"
source = sqlite.read_text()
marker = "static void bench_log("
assert source.count(marker) == 1
source = source.replace(marker, r"""
/* Worker-local totals avoid attributing a concurrent ingress commit to egress.
 * WAL commit time includes sync. A checkpoint can overlap other work. */
static _Thread_local unsigned long long costs[6];
void bp_bench_snapshot(unsigned long long *out){
  memcpy(out, costs, sizeof costs);
}
""" + marker)
marker = "  const char *base = path ? strrchr(path,'/') : 0;"
assert source.count(marker) == 1
sqlite.write_text(source.replace(marker, r"""
  int slot = !strcmp(phase,"writer") ? 0 : !strcmp(phase,"commit") ? 2 : 4;
  costs[slot]++;
  costs[slot+1] += bench_us()-start;
""" + marker))

trace = root / "trace.py"
marker = '        probe(phase, peer, &[], operation)'
assert trace.read_text().count(marker) == 1
with trace.open("a") as out:
    out.write("""
replace('        probe(phase, peer, &[], operation)', '''        if !matches!(phase, "arm" | "ccs_apply") {
            return probe(phase, peer, &[], operation);
        }
        // SAFETY: the benchmark C helper copies exactly six unsigned
        // 64-bit counters to this live stack array and retains no pointer.
        fn snapshot() -> [u64;6] {
            extern "C" { fn bp_bench_snapshot(out: *mut u64); }
            let mut data = [0u64;6];
            unsafe { bp_bench_snapshot(data.as_mut_ptr()); }
            data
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
