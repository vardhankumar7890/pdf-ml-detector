#!/usr/bin/env python3
"""
cv_by_group.py - a steadier estimate for the RECENT files than the single locked test split.

Why: the locked test set holds only ~19 recent malicious files, so "10/19 detected" is very uncertain.
Here every file gets scored exactly once by a model that did NOT see it (5-fold cross-validation,
"out-of-fold" predictions), so all 97 recent malicious files are measured instead of 19.

The folds keep the malicious/clean and contagio/recent mix equal, and the model is the same random
forest as train_model.py. Nothing is tuned on these results.

Usage:
  python cv_by_group.py --data dataset_v2/features.csv --groups groups.csv --out cv_v2
  (optional) --repeats 3   repeat with different fold splits and average the recent detection rate
"""
import argparse
import math
import os

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedKFold

import train_model as tm


def wilson(k, n, z=1.96):
    """95% confidence interval for a rate k/n (works for small n)."""
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (c - h, c + h)


def level(p, low, high):
    return "clean" if p < low else ("malicious" if p >= high else "suspicious")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--groups", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--low", type=float, default=0.30)
    ap.add_argument("--high", type=float, default=0.70)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    df, X, y = tm.load(a.data)
    groups = tm.load_groups(a.groups, df)
    strat = np.array([f"{l}_{g}" for l, g in zip(y, groups)])
    lines = [f"{a.folds}-fold cross-validation, random forest, {len(df)} files "
             f"({int(y.sum())} malicious, {int(len(y) - y.sum())} clean), {a.repeats} repeat(s)", ""]

    all_prob = np.zeros((a.repeats, len(df)))
    for r in range(a.repeats):
        skf = StratifiedKFold(n_splits=a.folds, shuffle=True, random_state=tm.SEED + r)
        for tr, te in skf.split(X, strat):
            model = tm.make_models()["random_forest"]
            model.fit(X.iloc[tr], y[tr])
            all_prob[r, te] = model.predict_proba(X.iloc[te])[:, 1]
        print(f"repeat {r + 1}/{a.repeats} done")

    for r in range(a.repeats):
        prob = all_prob[r]
        pred = (prob >= 0.5).astype(int)
        lines.append(f"--- repeat {r + 1}: overall  " + tm.fmt(tm.metrics(y, pred, prob)).split("\n")[0])
        for g in sorted(set(groups)):
            m = groups == g
            mal, cle = int(y[m].sum()), int((1 - y[m]).sum())
            s = f"    {g:10}"
            if mal:
                k = int(pred[m & (y == 1)].sum())
                lo, hi = wilson(k, mal)
                s += f" detection {k}/{mal} = {k / mal:.3f} (95% CI {lo:.2f}-{hi:.2f})"
            if cle:
                k = int(pred[m & (y == 0)].sum())
                s += f"   false positives {k}/{cle} = {k / cle:.4f}"
            lines.append(s)
        lines.append("")

    prob = all_prob.mean(axis=0)  # average over repeats for the risk table and per-file output
    lines.append(f"Risk levels (clean < {a.low}, suspicious {a.low}-{a.high}, malicious >= {a.high}), "
                 "averaged probability over repeats:")
    verdict = np.array([level(p, a.low, a.high) for p in prob])
    for g in sorted(set(groups)):
        m = groups == g
        for lab, name in [(1, "malicious files"), (0, "clean files")]:
            n = int((m & (y == lab)).sum())
            if not n:
                continue
            c = {v: int((m & (y == lab) & (verdict == v)).sum()) for v in ["clean", "suspicious", "malicious"]}
            lines.append(f"    {g:10} {name:16} n={n:5}  verdict clean={c['clean']}  suspicious={c['suspicious']}  "
                         f"malicious={c['malicious']}")
    text = "\n".join(lines)
    print("\n" + text)
    with open(os.path.join(a.out, "cv_results.txt"), "w") as fh:
        fh.write(text + "\n")
    out = df[["file", "sha256", "label"]].copy()
    out["group"] = groups
    out["prob_malicious_oof"] = prob
    out["risk_level"] = verdict
    out.to_csv(os.path.join(a.out, "oof_predictions.csv"), index=False)
    out[(out["label"] == "malicious") & (out["risk_level"] == "clean")].to_csv(
        os.path.join(a.out, "missed_malicious.csv"), index=False)
    print(f"Saved to {a.out}/: cv_results.txt, oof_predictions.csv, missed_malicious.csv")


if __name__ == "__main__":
    main()
