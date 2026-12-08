#!/usr/bin/env python3
"""
modern_cv.py - do the new content features (modern_features.py) help detect modern lure-style PDFs?

Uses ONLY the recent files (group 'recent'), 5-fold cross-validation, every file scored out-of-fold. Variants:
  S        structural features only (the existing 210 analyzer features)      <- what v3 already uses
  C        content features only (text, links, phones, images, keywords)
  S+C      structural + content
  S+C+M    structural + content + PDF-producer/metadata flags (can reflect how the files were made, not what they do:
           check that it does not just separate the two data SOURCES)
Reports detection@0.5, caught-or-escalated@0.3, false positives, with 95% confidence intervals.
Also trains a final modern model on all recent files (default variant S+C) and saves it.

  python modern_cv.py --data dataset_v3/features.csv --groups groups_v3.csv --modern modern_features_recent.csv \
                      --out modern_cv_out [--repeats 3] [--final S+C]
"""
import argparse
import math
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedKFold

import train_model as tm


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (c - h, c + h)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--groups", required=True)
    ap.add_argument("--modern", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--final", default="S+C", choices=["S", "C", "S+C", "S+C+M"])
    ap.add_argument("--drop-length", action="store_true",
                    help="drop text-length features (chars, words, chars per page) to test the source confound")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    df, X, y = tm.load(a.data)
    groups = tm.load_groups(a.groups, df)
    keep = np.where(groups == "recent")[0]
    df, X, y = df.iloc[keep].reset_index(drop=True), X.iloc[keep].reset_index(drop=True), y[keep]

    mf = pd.read_csv(a.modern, low_memory=False).drop_duplicates("sha256")
    mcols = [c for c in mf.columns if c.startswith("mf_")]
    meta = [c for c in mcols if c.startswith("mf_meta_") or c.startswith("mf_prod_")]
    content = [c for c in mcols if c not in meta and c not in ("mf_ok", "mf_timeout")]
    M = df[["sha256"]].merge(mf[["sha256"] + mcols], on="sha256", how="left")
    missing = int(M["mf_ok"].isna().sum())
    M = M.drop(columns="sha256").fillna(0.0)
    ok = int((M["mf_ok"] > 0).sum())
    dropped = []
    if a.drop_length:
        bad = ("text_chars", "text_words", "chars_per_page")
        dropped = [c for c in list(X.columns) + content + meta if any(b in c for b in bad)]
        X = X.drop(columns=[c for c in dropped if c in X.columns])
        content = [c for c in content if c not in dropped]
        meta = [c for c in meta if c not in dropped]
    lines = [f"Recent files only: {len(df)} ({int(y.sum())} malicious, {int((1 - y).sum())} clean). "
             f"content features extracted OK for {ok}, missing {missing}, timeouts {int(M['mf_timeout'].sum())}.", ""]

    if dropped:
        lines += ["TEXT-LENGTH FEATURES DROPPED: " + ", ".join(dropped), ""]
    sets = {"S": X, "C": M[content], "S+C": pd.concat([X, M[content]], axis=1),
            "S+C+M": pd.concat([X, M[content + meta]], axis=1)}
    lines.append(f"{a.repeats} repeat(s) of 5-fold CV, random forest. rows = variant")
    res = {}
    for name, F in sets.items():
        d5 = d3 = f5 = f3 = 0
        for r in range(a.repeats):
            skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=tm.SEED + r)
            prob = np.zeros(len(y))
            for tr, te in skf.split(F, y):
                m = tm.make_models()["random_forest"]
                m.fit(F.iloc[tr], y[tr])
                prob[te] = m.predict_proba(F.iloc[te])[:, 1]
            mal, cle = y == 1, y == 0
            d5 += (prob[mal] >= 0.5).sum(); d3 += (prob[mal] >= 0.3).sum()
            f5 += (prob[cle] >= 0.5).sum(); f3 += (prob[cle] >= 0.3).sum()
            if r == 0:
                res[name] = prob
        nm, nc = int(y.sum()) * a.repeats, int((1 - y).sum()) * a.repeats
        lo, hi = wilson(int(d5 / a.repeats), int(y.sum()))
        lines.append(f"  {name:6} detected@0.5 {d5 / nm:.3f} (CI {lo:.2f}-{hi:.2f}) | caught-or-escalated@0.3 {d3 / nm:.3f} | "
                     f"false positives@0.5 {f5 / nc:.4f} | flagged clean@0.3 {f3 / nc:.4f}")
        print(lines[-1], flush=True)

    # which new features matter (fit on all recent files with the chosen final variant)
    F = sets[a.final]
    model = tm.make_models()["random_forest"].fit(F, y)
    imp = pd.Series(model.feature_importances_, index=F.columns).sort_values(ascending=False)
    lines += ["", f"Top 15 features in the final model ({a.final}):"] + [f"  {k:34} {v:.4f}" for k, v in imp.head(15).items()]
    joblib.dump({"model": model, "model_name": f"modern_random_forest_{a.final}", "features": list(F.columns),
                 "threshold": 0.5, "structural": list(X.columns), "content": [c for c in F.columns if c.startswith("mf_")],
                 "trained_on": os.path.abspath(a.data)}, os.path.join(a.out, "modern_model.joblib"))
    pd.DataFrame({"file": df["file"], "sha256": df["sha256"], "label": df["label"],
                  **{f"prob_{k}": v for k, v in res.items()}}).to_csv(os.path.join(a.out, "recent_oof.csv"), index=False)
    text = "\n".join(lines)
    print("\n" + text)
    with open(os.path.join(a.out, "modern_cv_results_nolength.txt" if a.drop_length else "modern_cv_results.txt"), "w") as fh:
        fh.write(text + "\n")
    print(f"Saved to {a.out}/: modern_cv_results.txt, modern_model.joblib, recent_oof.csv")


if __name__ == "__main__":
    main()
