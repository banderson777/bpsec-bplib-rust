"""Instrument only the benchmark copy of the locked SQLite amalgamation on Linux."""
from pathlib import Path
import sys

src = Path(sys.argv[1]) / "sqlite3/sqlite3.c"
text = src.read_text()


def edit(needle, replacement):
    """Refuse to instrument a different implementation by accident."""
    global text
    if text.count(needle) != 1:
        raise ValueError(needle)
    text = text.replace(needle, replacement)


marker = "SQLITE_PRIVATE int sqlite3WalFrames(\n  Wal *pWal,"
edit(marker, r'''
#include <time.h>
#include <stdio.h>
static long long bench_us(void){
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (long long)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}
static void bench_log(const char *phase, long long start, int rc, const char *path){
  const char *base = path ? strrchr(path,'/') : 0;
  if(path && path[0]){
    fprintf(stderr,"SQL_TIME %s %lld %d %s\n",phase,bench_us()-start,rc,base?base+1:path);
  }
}
''' + marker)
for call, condition, name in [
    ("rc = walFrames(pWal, szPage, pList, nTruncate, isCommit, sync_flags);", "isCommit", "commit"),
    ("rc = walCheckpoint(pWal, db, eMode2, xBusy2, pBusyArg, sync_flags,zBuf);", "1", "checkpoint"),
]:
    edit(call, f'''long long start = bench_us();
    {call}
    if({condition}) bench_log("{name}",start,rc,pWal->zWalName);''')
edit("return btreeBeginTrans(p,wrflag,pSchemaVersion);", '''
    long long start = bench_us();
    int result = btreeBeginTrans(p,wrflag,pSchemaVersion);
    if(wrflag) bench_log("writer",start,result,sqlite3PagerFilename(p->pBt->pPager,0));
    return result;''')
src.write_text(text)
