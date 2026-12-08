#!/usr/bin/env python3
"""export_hashes.py - run in the VM. Writes ONLY hashes (no files, no content) for the label check.
  python export_hashes.py [--oof lab5/lab_oof.csv] [--out vt_queue.csv]
Groups: missed (all malicious files scored below 0.5), caught (40 random malicious files scored 0.5+),
clean (20 random clean files). The group names are only used for the summary.
"""
import argparse

import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--oof", default="lab5/lab_oof.csv")
ap.add_argument("--out", default="vt_queue.csv")
ap.add_argument("--col", default="prob_campaign_S+C+V+O")
a = ap.parse_args()
p = pd.read_csv(a.oof)
mal = p["label"].astype(str).str.lower().str.startswith("mal")
missed = p[mal & (p[a.col] < 0.5)].assign(group="missed")
caught = p[mal & (p[a.col] >= 0.5)].sample(40, random_state=42).assign(group="caught")
clean = p[~mal].sample(20, random_state=42).assign(group="clean")
q = pd.concat([missed, caught, clean])[["sha256", "group", a.col]].rename(columns={a.col: "score"})
q.to_csv(a.out, index=False)
print(q["group"].value_counts().to_string(), "\nSaved", a.out)
