# SPDX-License-Identifier: Apache-2.0
"""Use the expanded trace register and shifted signed-worker source anchor."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / 'qualification-91'))
import replay

if __name__ == '__main__':
    replay.run(Path(sys.argv[1]).resolve(), trace_path=HERE / 'traces.csv')
