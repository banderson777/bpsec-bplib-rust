/* Exercise the exact SQLite archive linked into the disposable host. */
#include "sqlite3.h"
#include <assert.h>
#include <stdio.h>

typedef unsigned long long Counters[10];
extern void bp_bench_snapshot(Counters out);

int main(int argc, char **argv) {
    sqlite3 *owner, *other;
    Counters start, blocked, committed, checkpoint;
    assert(argc == 2);
    assert(sqlite3_open(argv[1], &owner) == SQLITE_OK);
    assert(sqlite3_exec(owner, "PRAGMA journal_mode=WAL; CREATE TABLE t(i);"
                               "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK);
    assert(sqlite3_open(argv[1], &other) == SQLITE_OK);
    assert(sqlite3_exec(other, "PRAGMA synchronous=FULL", NULL, NULL, NULL) == SQLITE_OK);
    assert(sqlite3_busy_timeout(other, 10) == SQLITE_OK);
    bp_bench_snapshot(start);
    assert(sqlite3_exec(other, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_BUSY);
    bp_bench_snapshot(blocked);
    assert(blocked[0] > start[0] && blocked[6] > start[6] && blocked[7] > start[7]);
    assert(blocked[7] - start[7] <= blocked[1] - start[1]);
    assert(blocked[2] == start[2] && blocked[8] == start[8]);

    assert(sqlite3_exec(owner, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK);
    assert(sqlite3_exec(other, "INSERT INTO t VALUES (1)", NULL, NULL, NULL) == SQLITE_OK);
    bp_bench_snapshot(committed);
    assert(committed[6] == blocked[6] && committed[2] == blocked[2] + 1);
    assert(committed[8] > blocked[8] && committed[9] - blocked[9] <= committed[3] - blocked[3]);
    assert(sqlite3_wal_checkpoint(other, NULL) == SQLITE_OK);
    bp_bench_snapshot(checkpoint);
    assert(checkpoint[4] > committed[4] && checkpoint[8] == committed[8]);
    printf("Writer busy %llu us, WAL sync %llu us\n",
           blocked[7] - start[7], committed[9] - blocked[9]);
    assert(sqlite3_close(other) == SQLITE_OK);
    assert(sqlite3_close(owner) == SQLITE_OK);
    return 0;
}
