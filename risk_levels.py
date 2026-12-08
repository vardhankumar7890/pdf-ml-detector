#!/usr/bin/env python3
"""
risk_levels.py - turn the model's probability into a 3-level verdict and measure how well each level works.

  clean       probability < LOW    (default 0.30)
  suspicious  LOW <= probability < HIGH
  malicious   probability >= HIGH  (default 0.70)

Only the locked TEST files are used (the files the model never saw while training), so the numbers are honest.

Usage:
  python risk_levels.py --model model_v2/model.joblib --data dataset_v2/features.csv \
         --test model_v2/test_set_files.csv --groups groups.csv --out risk_v2
"""
import argparse
import os
import sys

import joblib
import numpy as np
import pandas as pd

ID_COLUMNS = ["file", "sha256", "label"]
ALWAYS_EXCLUDE = ["text_from_pymupdf", "qr_scan_done"]


def level(p, low, high):
    return "clean" if p < low else ("malicious" if p >= high else "suspicious")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--data", required=True)
    ap.add_argument("--test", required=True, help="test_set_files.csv written by train")
    ap.add_argument("--groups", default=None)
    ap.add_argument("--low", type=float, default=0.30)
    ap.add_argument("--high", type=float, default=0.70)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    bundle = joblib.load(a.model)
    df = pd.read_csv(a.data, low_memory=False)
    df["label"] = df["label"].astype(str).str.strip().str.lower()
    test = pd.read_csv(a.test)
    df = df[df["sha256"].isin(set(test["sha256"]))].reset_index(drop=True)
    if df.empty:
        sys.exit("no test files matched; check --test and --data")

    cols = [c for c in df.columns if c not in ID_COLUMNS + ALWAYS_EXCLUDE]
    X = df[cols].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    X = X.reindex(columns=bundle["features"], fill_value=0.0)
    df["prob_malicious"] = bundle["model"].predict_proba(X)[:, 1]
    df["risk_level"] = [level(p, a.low, a.high) for p in df["prob_malicious"]]

    if a.groups:
        g = pd.read_csv(a.groups)
        df["group"] = df["sha256"].astype(str).map(dict(zip(g["sha256"].astype(str), g["group"].astype(str)))).fillna("unknown")
    else:
        df["group"] = "all"

    lines = [f"Risk levels on {len(df)} locked test files: clean < {a.low}, suspicious {a.low}-{a.high}, malicious >= {a.high}", ""]
    for name, sub in [("ALL", df)] + [(k, v) for k, v in df.groupby("group")]:
        tab = pd.crosstab(sub["label"], sub["risk_level"]).reindex(
            index=["malicious", "clean"], columns=["clean", "suspicious", "malicious"], fill_value=0)
        lines.append(f"[{name}]  rows = true label, columns = verdict")
        lines.append(tab.to_string())
        nm, nc = tab.loc["malicious"].sum(), tab.loc["clean"].sum()
        if nm:
            lines.append(f"  malicious files: flagged malicious {tab.loc['malicious','malicious']}/{nm}, "
                         f"suspicious {tab.loc['malicious','suspicious']}/{nm}, "
                         f"missed (clean) {tab.loc['malicious','clean']}/{nm}  "
                         f"-> caught or escalated for review: {(nm - tab.loc['malicious','clean'])/nm:.3f}")
        if nc:
            lines.append(f"  clean files: wrongly malicious {tab.loc['clean','malicious']}/{nc}, "
                         f"wrongly suspicious {tab.loc['clean','suspicious']}/{nc}, "
                         f"correctly clean {tab.loc['clean','clean']}/{nc}")
        lines.append("")
    text = "\n".join(lines)
    print(text)
    with open(os.path.join(a.out, "risk_levels.txt"), "w") as fh:
        fh.write(text + "\n")
    df[["file", "sha256", "label", "group", "prob_malicious", "risk_level"]].to_csv(
        os.path.join(a.out, "risk_predictions.csv"), index=False)
    print(f"Saved to {a.out}/: risk_levels.txt, risk_predictions.csv")


if __name__ == "__main__":
    main()
