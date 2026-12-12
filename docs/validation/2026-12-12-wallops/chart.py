"""Build the public contact comparison from sanitized per-window results."""
import csv
import sys
from pathlib import Path
from itertools import accumulate


def read(path):
    """Read only the Wallops lane. Japan remains available in the same CSV."""
    rows = {}
    with path.open() as stream:
        for row in csv.DictReader(stream):
            if row["peer"] == "Wallops":
                rows.setdefault(row["run"], []).append(row)
    for series in rows.values():
        assert [int(r["contact"]) for r in series] == list(range(1, len(series)+1))
    return rows


def chart(directory):
    """Plot cumulative acknowledged starts against pass number for each pair."""
    history = read(directory/"previous-passes.csv")
    repeat = read(directory/"passes.csv")
    pairs = [(history, 1, "Original comparison"),
             (repeat, 1, "Repeat 1  ·  previous first"),
             (repeat, 2, "Repeat 2  ·  single copy first")]
    max_pass = max(25, *(len(rows) for dataset in [history, repeat] for rows in dataset.values()))
    step = 5
    limit = step * ((max_pass+step-1)//step)
    lines = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1140 432" role="img">',
             '<title>LEO-0 to Wallops cumulative successful transfers</title>',
             '<desc>Each panel compares the earlier and single-copy builds by contact, including empty openings.</desc>',
             '<rect width="1140" height="432" fill="#fbfcff"/>',
             '<g fill="#172942" font-family="sans-serif" font-size="14">',
             '<text x="32" y="36" font-size="22" font-weight="bold">LEO-0 to Wallops</text>',
             '<text x="32" y="61">Cumulative successful transfers by contact opening</text>']
    colors = ["#1555a1", "#b84515"]
    for i, title in enumerate(["Previous", "Single copy"]):
        x = 783 + i*154
        lines += [f'<path d="M{x} 44 h40" stroke="{colors[i]}" stroke-width="3" stroke-dasharray="{("7 4" if i==0 else "none")}"/>',
                  f'<text x="{x+48}" y="49">{title}</text>']
    for column, (dataset, trial, title) in enumerate(pairs):
        x = 68 + column * 365
        lines.append(f'<text x="{x+150}" y="105" font-weight="bold" text-anchor="middle">{title}</text>')
        for tick in range(0, 1025, 256):
            y = 356 - tick*220/1024
            lines += [f'<path d="M{x} {y}h310" stroke="#cfdbe7"/>',
                      f'<text x="{x-7}" y="{y+5}" text-anchor="end" font-size="12">{tick}</text>']
        for tick in range(0, limit+1, step):
            lines.append(f'<text x="{x+310*tick/limit}" y="379" text-anchor="middle">{tick}</text>')
        for i, prefix in [(1, "after"), (0, "before")]:
            series = dataset[f"{prefix}_4096_{trial}"]
            counts = list(accumulate((int(r["acked"]) for r in series), initial=0))
            points = " ".join(f"{x+310*n/limit:.2f},{356-count*220/1024:.2f}" for n,count in enumerate(counts))
            style = 'stroke-dasharray="7 4"' if i == 0 else ""
            lines.append(f'<polyline points="{points}" stroke="{colors[i]}" fill="none" stroke-width="3" {style}/>')
            final = x + 310*len(series)/limit
            lines.append(f'<circle cx="{final}" cy="{356-counts[-1]*220/1024}" r="{4 if i else 3}" fill="{colors[i]}"/>')
    lines.extend(['<text x="570" y="413" text-anchor="middle">Contact number, including unused openings through the last transfer</text>',
                  '</g>', '</svg>'])
    (directory/"wallops.svg").write_text("\n".join(lines)+"\n")


if __name__ == "__main__":
    chart(Path(sys.argv[1]))
