#!/usr/bin/env python3
"""
ocr_inspect.py - what did OCR see, and where does the model still fail?

  python ocr_inspect.py --ocr ocr.csv --oof lab4/lab_oof.csv [--variant S+C+V+O] [--out ocr_inspect.txt]

Prints: (1) how many files OCR could read, (2) average OCR features per group, (3) the malicious files the model
still misses with what OCR read from them, (4) the clean files wrongly flagged.
Uses the campaign-aware out-of-fold scores from lure_lab.py.
"""
import argparse
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--ocr", required=True)
ap.add_argument("--oof", required=True)
ap.add_argument("--variant", default="S+C+V+O")
ap.add_argument("--out", default="ocr_inspect.txt")
a = ap.parse_args()

o = pd.read_csv(a.ocr).drop_duplicates("sha256")
p = pd.read_csv(a.oof)
col = f"prob_campaign_{a.variant}"
if col not in p.columns:
    raise SystemExit(f"{col} not found. Columns: {[c for c in p.columns if c.startswith('prob_')]}")
d = p[["file", "sha256", "label", col]].merge(o.drop(columns="file"), on="sha256", how="left")
d["mal"] = (d["label"].astype(str).str.lower().str.startswith("mal")).astype(int)
L = []
L.append(f"Files: {len(d)} ({int(d.mal.sum())} malicious, {int((1 - d.mal).sum())} clean). Score column: {col}")
L.append(f"OCR read OK: malicious {d[d.mal == 1].of_ok.mean():.1%}, clean {d[d.mal == 0].of_ok.mean():.1%}; "
         f"timeouts: {int(d.of_timeout.sum())}")
L.append(f"Files with no text layer on page 1-2: malicious {(d[d.mal == 1].of_image_only_pages > 0).mean():.1%}, "
         f"clean {(d[d.mal == 0].of_image_only_pages > 0).mean():.1%}")
feats = [c for c in o.columns if c.startswith("of_") and c not in ("of_ok", "of_timeout")]
L += ["", "Average per group (malicious / clean):"]
for c in feats:
    L.append(f"  {c:24} {d[d.mal == 1][c].mean():9.3f} / {d[d.mal == 0][c].mean():9.3f}")
L += ["", "Share of files with at least one hit:"]
for c in ["of_urgent", "of_pay", "of_acct", "of_action", "of_brand", "of_phone", "of_money", "of_email"]:
    L.append(f"  {c:12} malicious {(d[d.mal == 1][c] > 0).mean():6.1%}   clean {(d[d.mal == 0][c] > 0).mean():6.1%}")
miss = d[(d.mal == 1) & (d[col] < 0.5)]
L += ["", f"Malicious files still missed at 0.5: {len(miss)} of {int(d.mal.sum())}",
      f"  of them with no OCR text at all (of_words == 0): {int((miss.of_words == 0).sum())}",
      f"  with a phone number: {int((miss.of_phone > 0).sum())}, with payment words: {int((miss.of_pay > 0).sum())}, "
      f"with action words: {int((miss.of_action > 0).sum())}"]
for _, r in miss.sort_values(col).head(25).iterrows():
    L.append(f"    {r['file'][:20]:20} score {r[col]:.2f} words {int(r.of_words):4} phone {int(r.of_phone)} "
             f"pay {int(r.of_pay)} action {int(r.of_action)} brand {int(r.of_brand)}")
fp = d[(d.mal == 0) & (d[col] >= 0.5)]
L += ["", f"Clean files flagged at 0.5: {len(fp)}"]
for _, r in fp.sort_values(col, ascending=False).head(15).iterrows():
    L.append(f"    {r['file'][:20]:20} score {r[col]:.2f} words {int(r.of_words):4} phone {int(r.of_phone)} "
             f"pay {int(r.of_pay)} action {int(r.of_action)} brand {int(r.of_brand)}")
open(a.out, "w").write("\n".join(L) + "\n")
print("\n".join(L))
