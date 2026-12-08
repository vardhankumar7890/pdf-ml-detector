#!/usr/bin/env python3
"""
make_groups.py - Record which source each PDF came from, so results can be reported per source.

Writes groups.csv with one line per file:  sha256,group
The sha256 matches the 'sha256' column in features.csv, so train_model.py can join them.

Usage (from ~/capstone/analyzer):
    python make_groups.py --out groups.csv \
        contagio=~/capstone/malicious_pdfs contagio=~/capstone/clean_pdfs \
        recent=~/capstone/malicious_recent recent=~/capstone/clean_recent

Each argument is GROUP=FOLDER. A folder can be listed under any group name you like.
"""

import argparse
import csv
import hashlib
import os
import sys


def main():
    ap = argparse.ArgumentParser(description="Write groups.csv (sha256,group) from source folders")
    ap.add_argument("pairs", nargs="+", help="GROUP=FOLDER, e.g. recent=~/capstone/clean_recent")
    ap.add_argument("--out", default="groups.csv")
    args = ap.parse_args()

    rows, counts = {}, {}
    for pair in args.pairs:
        if "=" not in pair:
            sys.exit(f"expected GROUP=FOLDER, got: {pair}")
        group, folder = pair.split("=", 1)
        folder = os.path.expanduser(folder)
        if not os.path.isdir(folder):
            sys.exit(f"folder not found: {folder}")
        for root, _, names in os.walk(folder):
            for n in names:
                h = hashlib.sha256()
                with open(os.path.join(root, n), "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                rows[h.hexdigest()] = group
                counts[group] = counts.get(group, 0) + 1

    with open(args.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["sha256", "group"])
        for sha, group in rows.items():
            w.writerow([sha, group])
    print(f"wrote {args.out}: " + ", ".join(f"{g}={c}" for g, c in counts.items()))


if __name__ == "__main__":
    main()
