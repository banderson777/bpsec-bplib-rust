# SPDX-License-Identifier: Apache-2.0
"""Short-lived read-only observer. This executable never loads a native BPNode image."""
from contextlib import closing
import json
import os
import sqlite3


def snapshot():
    """Return one consistent count of all retained and still active source records."""
    with closing(sqlite3.connect('file:rust-bpnode.db?mode=ro',uri=True,timeout=1)) as db:
        db.execute('PRAGMA query_only=ON')
        row = db.execute('SELECT COUNT(*),COUNT(frame) FROM records').fetchone()
        return dict(pid=os.getpid(),counts=list(row))


if __name__=='__main__':
    print(json.dumps(snapshot()))
