#!/usr/bin/env python3
"""inspect_misses.py - do the missed malicious files contain anything active?
  python inspect_misses.py [--oof lab4/lab_oof.csv] [--reports "rep_out/*/reports"]
"""
import argparse
import glob
import json

import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--oof", default="lab4/lab_oof.csv")
ap.add_argument("--reports", default="rep_out/*/reports")
ap.add_argument("--col", default="prob_campaign_S+C+V+O")
a = ap.parse_args()

p = pd.read_csv(a.oof)
p_all = p
p = p[p["label"].astype(str).str.lower().str.startswith("mal")]


def info(sha):
    g = glob.glob(f"{a.reports}/*_{sha[:8]}_report.json")
    if not g:
        return None
    d = json.load(open(g[0]))
    c = d.get("step5_content") or {}
    s4 = d.get("step4_graph") or {}
    s2 = d.get("step2_structure") or {}
    s1 = d.get("step1_raw") or {}
    n = lambda x: len(x or [])
    return dict(javascript=n(c.get("javascript")) > 0, url=n(c.get("urls")) > 0,
                launch=n(c.get("launch_actions")) > 0, embedded=n(c.get("embedded_files")) > 0,
                other_action=n(c.get("other_actions")) + n(c.get("unknown_actions")) > 0,
                auto_chain=n(s4.get("auto_trigger_chains")) > 0, click_chain=n(s4.get("click_trigger_chains")) > 0,
                dangerous_obj=n(s4.get("dangerous_objects")) > 0, many_eof=(s1.get("eof_count") or 0) > 1,
                bytes_after_eof=(s1.get("bytes_after_last_eof") or 0) > 0,
                redefined=(s2.get("objects_redefined_count") or 0) > 0,
                incomplete=not (d.get("analysis_status") or {}).get("complete", True))


rows, miss_rep = [], 0
for _, r in p.iterrows():
    i = info(str(r["sha256"]))
    if i is None:
        miss_rep += 1
        continue
    rows.append(dict(i, missed=bool(r[a.col] < 0.5)))
d = pd.DataFrame(rows)
d["anything_at_all"] = d.drop(columns=["missed", "incomplete"]).any(axis=1)
print(f"Reports found for {len(d)} of {len(p)} malicious files ({miss_rep} without a report)\n")
for name, g in d.groupby("missed"):
    print(("MISSED" if name else "DETECTED"), len(g), "files  (share of files, %)")
    print((g.drop(columns="missed").mean() * 100).round(1).to_string())
    print()

c = p_all[~p_all["label"].astype(str).str.lower().str.startswith("mal")]
rows = [info(str(x)) for x in c["sha256"]]
rows = [r for r in rows if r]
cd = pd.DataFrame(rows)
cd["anything_at_all"] = cd.drop(columns=["incomplete"]).any(axis=1)
print("CLEAN", len(cd), "files  (share of files, %)")
print((cd.mean() * 100).round(1).to_string())
