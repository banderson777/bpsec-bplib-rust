# SPDX-License-Identifier: Apache-2.0
"""Run the expanded CPU procedure set with its pinned test identifiers."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent/'qualification-91'))
import replay

if __name__ == '__main__':
    replay.run(Path(sys.argv[1]).resolve(), trace_path=ROOT/'traces.csv')
