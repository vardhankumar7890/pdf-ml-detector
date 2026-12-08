#!/usr/bin/env python3
"""
train_model.py - Train and evaluate malicious-PDF classifiers on features.csv from pdf_analyzer.py.

TRAIN (main dataset, e.g. Contagio):
    python train_model.py train --data dataset/features.csv --out model_out

    1. loads the features, removes identifier/tool-artifact columns
    2. locks away 20% as a final TEST set (stratified, fixed seed)
    3. signature-style RULE baseline (no learning)
    4. 5-fold cross-validation on the training set for:
       logistic regression, decision tree, random forest
    5. picks the best model by mean F1, trains it on the full training set
    6. evaluates it ONCE on the locked test set:
         - all test files
         - only files the analyzer analyzed completely
    7. retrains the same model WITHOUT "era" features (object streams etc.) and compares
    8. saves: model, feature list, metrics, confusion matrix, ROC curve,
       feature importance, list of misclassified files (for error analysis)

EVALUATE (a new labeled set, e.g. recent MalwareBazaar PDFs) with the saved model:
    python train_model.py evaluate --model model_out/model.joblib --data dataset_recent/features.csv --out eval_recent

Requires: pip install scikit-learn pandas matplotlib
"""

import argparse
import json
import os
import sys
import time

import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.inspection import permutation_importance
from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score, roc_auc_score,
                             confusion_matrix, roc_curve)

try:
    import matplotlib
    matplotlib.use("Agg")  # write images to files, no screen needed
    import matplotlib.pyplot as plt
except ImportError:
    plt = None

SEED = 42

# Not features: identifiers and the label
ID_COLUMNS = ["file", "sha256", "label"]
# Columns that describe the analysis environment, not the PDF (would leak tool differences into the model)
ALWAYS_EXCLUDE = ["text_from_pymupdf", "qr_scan_done"]
# "Era" features: mostly tell old files from new files (PDF version / producing software),
# not malicious from clean. Used for the robustness comparison.
ERA_FEATURES = ["objects_in_objstm", "xref_streams", "raw_kw_objstm", "parsed_kw_objstm",
                "hex_escaped_names", "no_producer", "no_creator"]


# --------------------------------------------------------------------------------------
# Data
# --------------------------------------------------------------------------------------
def load(path):
    df = pd.read_csv(path, low_memory=False)
    if "label" not in df.columns:
        sys.exit(f"{path} has no 'label' column. Run pdf_analyzer.py with --label.")
    df["label"] = df["label"].astype(str).str.strip().str.lower()
    bad = ~df["label"].isin(["malicious", "clean"])
    if bad.any():
        print(f"warning: dropping {bad.sum()} rows with labels other than malicious/clean")
        df = df[~bad]
    y = (df["label"] == "malicious").astype(int).to_numpy()
    feature_cols = [c for c in df.columns if c not in ID_COLUMNS + ALWAYS_EXCLUDE]
    X = df[feature_cols].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    return df, X, y


def load_groups(path, df):
    """groups.csv (sha256,group) -> one group name per row of df, e.g. 'contagio' or 'recent'."""
    if not path:
        return None
    g = pd.read_csv(path)
    mapping = dict(zip(g["sha256"].astype(str), g["group"].astype(str)))
    groups = df["sha256"].astype(str).map(mapping).fillna("unknown").to_numpy()
    counts = pd.Series(groups).value_counts().to_dict()
    print(f"groups: {counts}")
    return groups


def per_group_lines(groups, y, pred, prob):
    """Metrics for each group separately (e.g. old vs recent files)."""
    out = []
    for g in sorted(set(groups)):
        m = groups == g
        yy, pp, pr = y[m], pred[m], prob[m]
        mal, cle = int(yy.sum()), int(len(yy) - yy.sum())
        line = f"    {g:12} {len(yy):6} files ({mal} malicious, {cle} clean): "
        if mal:
            line += f"detection rate {pp[yy == 1].mean():.4f} ({int(pp[yy == 1].sum())}/{mal})  "
        if cle:
            line += f"false positive rate {pp[yy == 0].mean():.4f} ({int(pp[yy == 0].sum())}/{cle})"
        out.append(line)
    return out


def metrics(y_true, y_pred, y_prob=None):
    m = {
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),      # = detection rate (TPR)
        "f1": f1_score(y_true, y_pred, zero_division=0),
    }
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    m.update({"TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp),
              "false_positive_rate": fp / (fp + tn) if (fp + tn) else 0.0,
              "false_negative_rate": fn / (fn + tp) if (fn + tp) else 0.0})
    if y_prob is not None and len(set(y_true)) == 2:
        m["roc_auc"] = roc_auc_score(y_true, y_prob)
    return m


def fmt(m):
    keys = ["accuracy", "precision", "recall", "f1", "roc_auc", "false_positive_rate", "false_negative_rate"]
    s = "  ".join(f"{k}={m[k]:.4f}" for k in keys if k in m)
    if "TP" in m:
        s += f"\n    confusion: TN={m['TN']}  FP={m['FP']}  FN={m['FN']}  TP={m['TP']}"
    return s


# --------------------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------------------
def make_models():
    return {
        "logistic_regression": make_pipeline(
            StandardScaler(), LogisticRegression(max_iter=3000, class_weight="balanced", random_state=SEED)),
        "decision_tree": DecisionTreeClassifier(min_samples_leaf=2, class_weight="balanced", random_state=SEED),
        "random_forest": RandomForestClassifier(n_estimators=300, min_samples_leaf=1, class_weight="balanced",
                                                n_jobs=-1, random_state=SEED),
    }


def rule_baseline(X):
    """Signature-style rule: malicious if any classic high-risk indicator is present."""
    def col(name):
        return X[name] if name in X.columns else pd.Series(0, index=X.index)
    flagged = ((col("auto_to_javascript") > 0) | (col("auto_to_launch") > 0) | (col("launch_count") > 0) |
               (col("embedded_executable") > 0) | (col("js_heap_spray_suspected") > 0) |
               (col("auto_to_embedded") > 0))
    return flagged.astype(int).to_numpy()


def importance(model, X_test, y_test, names):
    """Built-in importance for tree models, permutation importance otherwise."""
    est = model[-1] if hasattr(model, "steps") else model
    if hasattr(est, "feature_importances_"):
        imp = est.feature_importances_
        kind = "impurity (built-in)"
    else:
        r = permutation_importance(model, X_test, y_test, n_repeats=5, random_state=SEED, n_jobs=-1, scoring="f1")
        imp = r.importances_mean
        kind = "permutation"
    s = pd.Series(imp, index=names).sort_values(ascending=False)
    return s, kind


# --------------------------------------------------------------------------------------
# Plots (skipped if matplotlib is missing)
# --------------------------------------------------------------------------------------
def plot_confusion(m, title, path):
    if plt is None:
        return
    cm = np.array([[m["TN"], m["FP"]], [m["FN"], m["TP"]]])
    fig, ax = plt.subplots(figsize=(4.5, 4))
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]}", ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=13)
    ax.set_xticks([0, 1], ["clean", "malicious"])
    ax.set_yticks([0, 1], ["clean", "malicious"])
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_roc(y, prob, title, path):
    if plt is None or len(set(y)) < 2:
        return
    fpr, tpr, _ = roc_curve(y, prob)
    fig, ax = plt.subplots(figsize=(4.5, 4))
    ax.plot(fpr, tpr, label=f"AUC = {roc_auc_score(y, prob):.4f}")
    ax.plot([0, 1], [0, 1], "--", color="gray")
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title(title)
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_importance(s, path, top=20):
    if plt is None:
        return
    s = s.head(top)[::-1]
    fig, ax = plt.subplots(figsize=(7, 6))
    ax.barh(s.index, s.values)
    ax.set_xlabel("Importance")
    ax.set_title(f"Top {top} features")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


# --------------------------------------------------------------------------------------
# TRAIN
# --------------------------------------------------------------------------------------
def train(args):
    os.makedirs(args.out, exist_ok=True)
    report = []

    def say(line=""):
        print(line)
        report.append(line)

    df, X, y = load(args.data)
    say(f"Data: {args.data}")
    say(f"  {len(df)} files: {int(y.sum())} malicious, {int(len(y) - y.sum())} clean, {X.shape[1]} features")

    # ---- 1. locked test split ----
    idx = np.arange(len(df))
    groups = load_groups(args.groups, df)
    strat = y if groups is None else np.array([f"{a}_{b}" for a, b in zip(y, groups)])  # keep group mix equal
    tr, te = train_test_split(idx, test_size=args.test_size, stratify=strat, random_state=SEED)
    Xtr, Xte, ytr, yte = X.iloc[tr], X.iloc[te], y[tr], y[te]
    df.iloc[te][["file", "sha256", "label"]].to_csv(os.path.join(args.out, "test_set_files.csv"), index=False)
    say(f"  train: {len(tr)}   locked test: {len(te)} (list saved in test_set_files.csv)")

    # ---- 2. rule baseline (evaluated on the test set; it has nothing to learn) ----
    say("\n[1] Rule-based baseline (signature-style, no learning) on the test set")
    rb = metrics(yte, rule_baseline(Xte))
    say("    " + fmt(rb))

    # ---- 3. cross-validation on the training set ----
    say(f"\n[2] 5-fold cross-validation on the training set")
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    scoring = ["accuracy", "precision", "recall", "f1", "roc_auc"]
    rows = []
    for name, model in make_models().items():
        t0 = time.time()
        r = cross_validate(model, Xtr, ytr, cv=cv, scoring=scoring, n_jobs=1)
        row = {"model": name}
        for s in scoring:
            row[f"{s}_mean"] = r[f"test_{s}"].mean()
            row[f"{s}_std"] = r[f"test_{s}"].std()
        row["seconds"] = time.time() - t0
        rows.append(row)
        say(f"    {name:20} " + "  ".join(f"{s}={row[f'{s}_mean']:.4f}±{row[f'{s}_std']:.4f}" for s in scoring)
            + f"  ({row['seconds']:.0f}s)")
    cvdf = pd.DataFrame(rows)
    cvdf.to_csv(os.path.join(args.out, "cv_results.csv"), index=False)
    best = cvdf.sort_values("f1_mean", ascending=False).iloc[0]["model"]
    say(f"    -> best by mean F1: {best}")

    # ---- 4. final model on the full training set, ONE evaluation on the test set ----
    model = make_models()[best]
    model.fit(Xtr, ytr)
    prob = model.predict_proba(Xte)[:, 1]
    pred = (prob >= 0.5).astype(int)
    say(f"\n[3] {best} on the locked TEST set (all files)")
    m_all = metrics(yte, pred, prob)
    say("    " + fmt(m_all))
    plot_confusion(m_all, f"{best} - test set", os.path.join(args.out, "confusion_matrix.png"))
    plot_roc(yte, prob, f"{best} - ROC (test set)", os.path.join(args.out, "roc_curve.png"))

    complete = Xte["analysis_complete"].to_numpy() == 1 if "analysis_complete" in Xte.columns else np.ones(len(te), bool)
    if groups is not None:
        say("    per group (test set):")
        for line in per_group_lines(groups[te], yte, pred, prob):
            say(line)

    say(f"\n[4] Same model, test files the analyzer analyzed COMPLETELY ({int(complete.sum())} of {len(te)})")
    m_complete = metrics(yte[complete], pred[complete], prob[complete])
    say("    " + fmt(m_complete))
    if (~complete).any():
        say(f"    incomplete test files: {int((~complete).sum())}, of which malicious: {int(yte[~complete].sum())}")

    # ---- 5. without era features ----
    era = [c for c in ERA_FEATURES if c in X.columns]
    say(f"\n[5] Same model type WITHOUT era features: {', '.join(era)}")
    m2 = make_models()[best]
    m2.fit(Xtr.drop(columns=era), ytr)
    prob2 = m2.predict_proba(Xte.drop(columns=era))[:, 1]
    m_noera = metrics(yte, (prob2 >= 0.5).astype(int), prob2)
    say("    " + fmt(m_noera))
    say(f"    change in F1 vs. with era features: {m_noera['f1'] - m_all['f1']:+.4f}")

    # ---- 6. feature importance ----
    imp, kind = importance(model, Xte, yte, list(X.columns))
    imp.to_csv(os.path.join(args.out, "feature_importance.csv"), header=["importance"])
    plot_importance(imp, os.path.join(args.out, "feature_importance.png"))
    say(f"\n[6] Top 15 features ({kind} importance)")
    for k, v in imp.head(15).items():
        say(f"    {k:35} {v:.4f}")

    # ---- 7. misclassified files for error analysis ----
    mis = df.iloc[te][["file", "sha256", "label"]].copy()
    mis["prob_malicious"] = prob
    mis["predicted"] = np.where(pred == 1, "malicious", "clean")
    mis["analysis_complete"] = Xte["analysis_complete"].to_numpy() if "analysis_complete" in Xte.columns else 1
    mis = mis[mis["predicted"] != mis["label"]].sort_values("prob_malicious")
    mis.to_csv(os.path.join(args.out, "misclassified.csv"), index=False)
    say(f"\n[7] Misclassified test files: {len(mis)} (saved in misclassified.csv; "
        f"{int((mis['label'] == 'clean').sum())} false positives, {int((mis['label'] == 'malicious').sum())} false negatives)")

    # ---- 8. save ----
    joblib.dump({"model": model, "model_name": best, "features": list(X.columns), "threshold": 0.5,
                 "trained_on": os.path.abspath(args.data), "seed": SEED}, os.path.join(args.out, "model.joblib"))
    results = {"rule_baseline_test": rb, "cv": rows, "best_model": best, "test_all": m_all,
               "test_complete_only": m_complete, "test_without_era_features": m_noera,
               "era_features": era, "top_features": imp.head(30).to_dict()}
    with open(os.path.join(args.out, "results.json"), "w") as fh:
        json.dump(results, fh, indent=2, default=float)
    with open(os.path.join(args.out, "results.txt"), "w") as fh:
        fh.write("\n".join(report) + "\n")
    say(f"\nSaved to {args.out}/: model.joblib, results.txt, results.json, cv_results.csv, feature_importance.csv,"
        f" misclassified.csv, test_set_files.csv" + (", *.png charts" if plt else " (install matplotlib for charts)"))


# --------------------------------------------------------------------------------------
# EVALUATE a saved model on another labeled dataset
# --------------------------------------------------------------------------------------
def evaluate(args):
    os.makedirs(args.out, exist_ok=True)
    bundle = joblib.load(args.model)
    model, feats, thr = bundle["model"], bundle["features"], bundle["threshold"]
    df, X, y = load(args.data)
    missing = [c for c in feats if c not in X.columns]
    if missing:
        print(f"warning: {len(missing)} feature(s) missing in this file, filled with 0: {missing[:10]}")
    X = X.reindex(columns=feats, fill_value=0.0)
    prob = model.predict_proba(X)[:, 1]
    pred = (prob >= thr).astype(int)
    lines = [f"Model: {args.model} ({bundle['model_name']}, trained on {bundle['trained_on']})",
             f"Data:  {args.data}  ({len(df)} files: {int(y.sum())} malicious, {int(len(y) - y.sum())} clean)"]
    m = metrics(y, pred, prob if len(set(y)) == 2 else None)
    lines.append("    " + fmt(m))
    groups = load_groups(args.groups, df)
    if groups is not None:
        lines.append("    per group:")
        lines += per_group_lines(groups, y, pred, prob)
    if len(set(y)) == 1:
        lines.append("    (only one class in this set: accuracy here equals the detection rate"
                     f" {'for malicious files' if y[0] == 1 else 'for clean files'})")
    out = df[["file", "sha256", "label"]].copy()
    out["prob_malicious"] = prob
    out["predicted"] = np.where(pred == 1, "malicious", "clean")
    out.to_csv(os.path.join(args.out, "predictions.csv"), index=False)
    out[out["predicted"] != out["label"]].to_csv(os.path.join(args.out, "misclassified.csv"), index=False)
    if len(set(y)) == 2:
        plot_confusion(m, "evaluation set", os.path.join(args.out, "confusion_matrix.png"))
    with open(os.path.join(args.out, "results.txt"), "w") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"Saved to {args.out}/: results.txt, predictions.csv, misclassified.csv")


def main():
    ap = argparse.ArgumentParser(description="Train / evaluate malicious-PDF classifiers")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("train")
    t.add_argument("--data", default="dataset/features.csv")
    t.add_argument("--out", default="model_out")
    t.add_argument("--test-size", type=float, default=0.2)
    t.add_argument("--groups", default=None, help="optional groups.csv (sha256,group) for per-group results")
    e = sub.add_parser("evaluate")
    e.add_argument("--model", default="model_out/model.joblib")
    e.add_argument("--data", required=True)
    e.add_argument("--out", default="eval_out")
    e.add_argument("--groups", default=None, help="optional groups.csv (sha256,group) for per-group results")
    args = ap.parse_args()
    train(args) if args.cmd == "train" else evaluate(args)


if __name__ == "__main__":
    main()
