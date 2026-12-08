#!/usr/bin/env python3
"""
lure_lab.py - fair test of new features on the RECENT files only, with campaign-aware folds.

Why: many recent malicious files are near-copies of each other (one campaign, same layout, new link). With ordinary
cross-validation, copies sit on both sides of a split and the score is too good. Here files that look alike are put
in one cluster and a whole cluster is either in training or in testing (StratifiedGroupKFold). The same variants are
also scored with ordinary folds so you can see how much the ordinary test over-states.

Variants (a variant is skipped if its feature file is not given):
  S      structural features (the analyzer's features)
  S+C    + content features   (--modern  modern.csv  from modern_features.py)
  S+V    + page-layout features (--visual visual.csv from modern_visual.py)
  S+C+V  all three

  python lure_lab.py --data dataset_v3/features.csv --groups groups_v3.csv --out lab_out \
                     [--modern modern.csv] [--visual visual.csv] [--cluster-threshold 4] [--repeats 3] [--drop-length]
"""
import argparse
import math
import os

import numpy as np
import pandas as pd
from sklearn.cluster import AgglomerativeClustering
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold

import train_model as tm


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def clusters_for(X, thr):
    Z = np.log1p(np.clip(X.to_numpy(dtype=float), 0, None))
    sd = Z.std(axis=0)
    Z = (Z[:, sd > 0] - Z[:, sd > 0].mean(axis=0)) / sd[sd > 0]
    return AgglomerativeClustering(n_clusters=None, distance_threshold=thr, linkage="average").fit_predict(Z)


def cluster_stats(cl, y):
    sizes = pd.Series(cl).value_counts()
    big = set(sizes[sizes >= 2].index)
    in_big = np.array([c in big for c in cl])
    return (f"{len(sizes)} clusters, {int((sizes == 1).sum())} single files, largest {int(sizes.max())}; "
            f"{in_big[y == 1].mean():.0%} of malicious and {in_big[y == 0].mean():.0%} of clean files have a near-copy")


def add_features(df, path, prefix, skip):
    f = pd.read_csv(path, low_memory=False).drop_duplicates("sha256")
    cols = [c for c in f.columns if c.startswith(prefix) and c not in skip]
    M = df[["sha256"]].merge(f[["sha256"] + cols], on="sha256", how="left").drop(columns="sha256").fillna(0.0)
    return M[cols]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--groups", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--modern")
    ap.add_argument("--visual")
    ap.add_argument("--ocr")
    ap.add_argument("--streams")
    ap.add_argument("--cluster-threshold", type=float, default=4.0)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--drop-length", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    df, X, y = tm.load(a.data)
    groups = tm.load_groups(a.groups, df)
    keep = np.where(groups == "recent")[0]
    df, X, y = df.iloc[keep].reset_index(drop=True), X.iloc[keep].reset_index(drop=True), y[keep]

    C = V = None
    if a.modern:
        C = add_features(df, a.modern, "mf_", ("mf_ok", "mf_timeout"))
        C = C[[c for c in C.columns if not (c.startswith("mf_meta_") or c.startswith("mf_prod_"))]]
    if a.visual:
        V = add_features(df, a.visual, "vf_", ("vf_ok", "vf_timeout"))
    O = add_features(df, a.ocr, "of_", ("of_ok", "of_timeout")) if a.ocr else None
    T = add_features(df, a.streams, "sf_", ("sf_ok", "sf_timeout")) if a.streams else None
    if a.drop_length:
        bad = ("text_chars", "text_words", "chars_per_page", "of_chars", "of_words", "sf_total_decoded_log", "sf_max_decoded_log")
        X = X[[c for c in X.columns if not any(b in c for b in bad)]]
        if C is not None:
            C = C[[c for c in C.columns if not any(b in c for b in bad)]]
        if O is not None:
            O = O[[c for c in O.columns if not any(b in c for b in bad)]]
        if T is not None:
            T = T[[c for c in T.columns if not any(b in c for b in bad)]]

    lines = [f"Recent files only: {len(df)} ({int(y.sum())} malicious, {int((1 - y).sum())} clean).", "",
             "How alike the files are (clusters of near-copies, from the structural features):"]
    for t in (2, 4, 6, 8):
        lines.append(f"  threshold {t}: " + cluster_stats(clusters_for(X, t), y))
    cl = clusters_for(X, a.cluster_threshold)
    lines += ["", f"Using threshold {a.cluster_threshold}: " + cluster_stats(cl, y), ""]

    sets = {"S": X}
    if C is not None:
        sets["S+C"] = pd.concat([X, C], axis=1)
    if V is not None:
        sets["S+V"] = pd.concat([X, V], axis=1)
    if C is not None and V is not None:
        sets["S+C+V"] = pd.concat([X, C, V], axis=1)
    if O is not None:
        sets["S+O"] = pd.concat([X, O], axis=1)
        if C is not None:
            sets["S+C+O"] = pd.concat([X, C, O], axis=1)
        if C is not None and V is not None:
            sets["S+C+V+O"] = pd.concat([X, C, V, O], axis=1)

    if T is not None:
        sets["S+T"] = pd.concat([X, T], axis=1)
        if C is not None:
            sets["S+C+T"] = pd.concat([X, C, T], axis=1)
        if C is not None and V is not None and O is not None:
            sets["S+C+V+O+T"] = pd.concat([X, C, V, O, T], axis=1)

    oof = {}
    for mode in ("random", "campaign"):
        lines.append(f"{a.repeats} repeat(s) of 5-fold CV, random forest, folds = {mode.upper()}"
                     + (" (whole clusters held out)" if mode == "campaign" else ""))
        for name, F in sets.items():
            d5 = d3 = f5 = f3 = 0
            for r in range(a.repeats):
                seed = tm.SEED + r
                if mode == "random":
                    splits = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed).split(F, y)
                else:
                    splits = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed).split(F, y, cl)
                prob = np.zeros(len(y))
                for tr, te in splits:
                    m = tm.make_models()["random_forest"]
                    m.fit(F.iloc[tr], y[tr])
                    prob[te] = m.predict_proba(F.iloc[te])[:, 1]
                mal, cle = y == 1, y == 0
                d5 += (prob[mal] >= 0.5).sum(); d3 += (prob[mal] >= 0.3).sum()
                f5 += (prob[cle] >= 0.5).sum(); f3 += (prob[cle] >= 0.3).sum()
                if r == 0:
                    oof[(mode, name)] = prob
            nm, nc = int(y.sum()) * a.repeats, int((1 - y).sum()) * a.repeats
            lo, hi = wilson(int(d5 / a.repeats), int(y.sum()))
            lines.append(f"  {name:10} detected@0.5 {d5 / nm:.3f} (CI {lo:.2f}-{hi:.2f}) | caught-or-escalated@0.3 "
                         f"{d3 / nm:.3f} | false positives@0.5 {f5 / nc:.4f} | flagged clean@0.3 {f3 / nc:.4f}")
            print(lines[-1], flush=True)
        lines.append("")

    pd.DataFrame({"file": df["file"], "sha256": df["sha256"], "label": df["label"], "cluster": cl,
                  **{f"prob_{m}_{n}": p for (m, n), p in oof.items()}}).to_csv(
        os.path.join(a.out, "lab_oof.csv"), index=False)
    text = "\n".join(lines)
    print("\n" + text)
    with open(os.path.join(a.out, "lab_results" + ("_nolength" if a.drop_length else "") + ".txt"), "w") as fh:
        fh.write(text + "\n")
    print(f"Saved to {a.out}/")


if __name__ == "__main__":
    main()
