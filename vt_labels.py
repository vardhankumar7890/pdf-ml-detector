#!/usr/bin/env python3
"""vt_labels.py - what do the antivirus engines call the files?   python vt_labels.py vt_results.csv"""
import csv
import sys
from collections import Counter

rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
for g in ("missed", "caught"):
    c = Counter((r["threat_label"] or "(none)") for r in rows if r["group"] == g)
    print(f"\n{g}: {sum(c.values())} files, top labels")
    for k, v in c.most_common(12):
        print(f"  {v:4}  {k}")
    t = Counter(r["type"] for r in rows if r["group"] == g)
    print("  file types:", dict(t.most_common(4)))
