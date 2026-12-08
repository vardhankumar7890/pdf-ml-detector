#!/usr/bin/env python3
"""
scan_pdf.py - explained verdict for one PDF or a folder of PDFs (static analysis only, nothing is opened or run).

  python scan_pdf.py <file_or_folder> --model model_v3/model.joblib --out scan_out

What it does
  1. runs pdf_analyzer.py (same folder as this script) on the input -> features + detailed reports
  2. scores every file with the saved model -> probability and a 3-level verdict
       clean < LOW  |  suspicious  |  malicious >= HIGH   (defaults 0.30 / 0.70)
  3. explains the score: which features pushed it up or down (per-file feature contributions of the random forest)
  4. writes ONE self-contained HTML file (scan_out/report.html) + scan_results.csv. All text from the PDF is HTML-escaped.

Run it inside the isolated VM like the analyzer.
"""
import argparse
import datetime
import html
import json
import os
import subprocess
import sys
import tempfile

import joblib
import numpy as np
import pandas as pd

ID_COLUMNS = ["file", "sha256", "label"]
ALWAYS_EXCLUDE = ["text_from_pymupdf", "qr_scan_done"]
HERE = os.path.dirname(os.path.abspath(__file__))

# readable names for the most common features (others fall back to the raw name)
NICE = {
    "js_count": "JavaScript objects", "raw_kw_javascript": "'/JavaScript' keyword in raw file",
    "raw_kw_js": "'/JS' keyword in raw file", "parsed_kw_javascript": "'/JavaScript' after parsing",
    "auto_to_javascript": "JavaScript that runs automatically on open", "parser_warnings": "parser warnings (damaged / odd structure)",
    "docdata_max_length": "longest document-data string", "file_size": "file size (bytes)", "num_objects": "number of objects",
    "no_producer": "no producer name recorded", "xref_sections": "xref sections", "eof_count": "%%EOF markers",
    "js_max_entropy": "randomness of the JavaScript (obfuscation sign)", "js_longest_string": "longest JavaScript string",
    "url_count": "URLs found", "link_count": "clickable links", "image_objects": "image objects", "image_count": "images drawn",
    "qr_count": "QR codes decoded", "edges": "references between objects",
}


def nice(name):
    return NICE.get(name, name.replace("_", " "))


def level(p, low, high):
    return "clean" if p < low else ("malicious" if p >= high else "suspicious")


def rf_contributions(rf, x):
    """Per-feature contribution to the malicious probability for one sample (random forest).
    probability = bias + sum(contributions). Walks every tree's decision path."""
    n_feat = x.shape[0]
    contrib = np.zeros(n_feat)
    bias = 0.0
    x2 = x.reshape(1, -1).astype(np.float32)
    for est in rf.estimators_:
        t = est.tree_
        vals = t.value[:, 0, :]
        p = vals[:, 1] / np.maximum(vals.sum(axis=1), 1e-12)
        path = est.decision_path(x2).indices  # node ids; children always have larger ids than parents
        bias += p[path[0]]
        for a, b in zip(path[:-1], path[1:]):
            contrib[t.feature[a]] += p[b] - p[a]
    n = len(rf.estimators_)
    return bias / n, contrib / n


def run_analyzer(target, outdir):
    cmd = [sys.executable, os.path.join(HERE, "pdf_analyzer.py"), target, "-o", outdir]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("analyzer failed:\n" + r.stdout[-1500:] + r.stderr[-1500:])
    return r.stdout


def find_report(outdir, name, sha):
    rd = os.path.join(outdir, "reports")
    if not os.path.isdir(rd):
        return None
    for f in os.listdir(rd):
        if f.endswith("_report.json") and sha[:8] in f:
            with open(os.path.join(rd, f), encoding="utf-8", errors="replace") as fh:
                return json.load(fh)
    return None


E = html.escape
CSS = """
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#f4f5f7;color:#1f2933}
.wrap{max-width:980px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px} .sub{color:#667;font-size:13px;margin-bottom:18px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:14px}
th,td{border:1px solid #dde1e6;padding:7px 10px;text-align:left;vertical-align:top} th{background:#eef0f3}
details{background:#fff;border:1px solid #dde1e6;border-radius:8px;margin:14px 0;padding:0}
summary{cursor:pointer;padding:12px 16px;font-weight:600;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.body{padding:4px 18px 16px}
.badge{display:inline-block;padding:3px 10px;border-radius:12px;color:#fff;font-size:12px;font-weight:700;text-transform:uppercase}
.clean{background:#2e8b57}.suspicious{background:#d98c00}.malicious{background:#c0392b}
.bar{height:14px;background:#e4e7eb;border-radius:7px;position:relative;margin:8px 0 2px;overflow:hidden}
.bar i{display:block;height:100%}.mark{position:absolute;top:-2px;width:2px;height:18px;background:#333}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;color:#445;word-break:break-all}
.up{color:#b03a2e}.down{color:#1e7b4b} ul{margin:6px 0 10px 18px;padding:0} li{margin:3px 0}
.note{background:#fff8e1;border:1px solid #f0d98c;border-radius:6px;padding:8px 12px;font-size:13px;margin:10px 0}
.warn{background:#fdecea;border-color:#f1b0a8}
h3{font-size:15px;margin:16px 0 4px}
"""


def file_section(r, low, high):
    p, lv = r["prob"], r["level"]
    color = {"clean": "#2e8b57", "suspicious": "#d98c00", "malicious": "#c0392b"}[lv]
    h = [f'<details {"open" if r["only_one"] else ""}><summary><span class="badge {lv}">{lv}</span>'
         f'<span>{E(r["name"])}</span><span class="mono">risk score {p:.2f}</span></summary><div class="body">']
    h.append(f'<div class="bar"><i style="width:{p * 100:.1f}%;background:{color}"></i>'
             f'<span class="mark" style="left:{low * 100:.0f}%"></span><span class="mark" style="left:{high * 100:.0f}%"></span></div>'
             f'<div class="mono">0 &nbsp; (marks: {low:.2f} = suspicious starts, {high:.2f} = malicious starts) &nbsp; 1</div>')
    h.append(f'<p class="mono">SHA-256: {E(r["sha256"])}<br>MD5: {E(r.get("md5", ""))}</p>')
    st = r.get("status") or {}
    if not st.get("complete", True):
        h.append('<div class="note warn"><b>Analysis was not complete</b> '
                 f'({E(str(st.get("status")))}; reason: {E(str(st.get("reason")))}). In our data, incomplete files were mostly '
                 'malicious, so treat this file with extra caution.</div>')
    if lv == "clean":
        h.append('<div class="note">No strong structural indicators were found. This does <b>not</b> prove the file is safe: '
                 'the detector looks at how the file is built, not what a message in it asks the reader to do '
                 '(for example a fake invoice or a fake security alert).</div>')
    elif lv == "suspicious":
        h.append('<div class="note">Borderline score: recommend human review before opening.</div>')
    h.append("<h3>What the analyzer found</h3>")
    summ = r.get("summary") or []
    h.append("<ul>" + "".join(f"<li>{E(str(s))}</li>" for s in summ) + "</ul>" if summ
             else "<p>No notable findings (no scripts, launch actions, embedded files or suspicious links).</p>")
    h.append("<h3>Why this score</h3>")
    if r.get("explain"):
        up, down = r["explain"]["up"], r["explain"]["down"]
        h.append('<p>Features that pushed the score <b class="up">toward malicious</b>:</p><ul>' +
                 "".join(f'<li><span class="up">+{c:.3f}</span> {E(nice(n))} = {E(fmtv(v))}</li>' for n, v, c in up) +
                 "</ul>" if up else "<p>Nothing pushed the score toward malicious.</p>")
        if down:
            h.append('<p>Features that pushed it <b class="down">toward clean</b>:</p><ul>' +
                     "".join(f'<li><span class="down">{c:.3f}</span> {E(nice(n))} = {E(fmtv(v))}</li>' for n, v, c in down) + "</ul>")
        h.append(f'<p class="mono">starting point (average over training files) {r["explain"]["bias"]:.2f}; '
                 'the contributions add up to the final score.</p>')
    else:
        h.append("<p>This model type has no per-file explanation.</p>")
    keys = r.get("key_facts") or {}
    if keys:
        h.append("<h3>Key numbers</h3><table><tr>" + "".join(f"<th>{E(nice(k))}</th>" for k in keys) + "</tr><tr>" +
                 "".join(f"<td>{E(fmtv(v))}</td>" for v in keys.values()) + "</tr></table>")
    h.append("</div></details>")
    return "\n".join(h)


def fmtv(v):
    try:
        f = float(v)
        return str(int(f)) if f == int(f) else f"{f:.3f}"
    except Exception:
        return str(v)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", default="scan_out")
    ap.add_argument("--low", type=float, default=0.30)
    ap.add_argument("--high", type=float, default=0.70)
    ap.add_argument("--top", type=int, default=7, help="features shown per direction")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    work = tempfile.mkdtemp(prefix="scan_", dir=a.out)

    print("1/3 analyzing (static, nothing is executed)...")
    run_analyzer(a.input, work)
    fcsv = os.path.join(work, "features.csv")
    df = pd.read_csv(fcsv, low_memory=False)

    print("2/3 scoring...")
    bundle = joblib.load(a.model)
    model, feats = bundle["model"], bundle["features"]
    cols = [c for c in df.columns if c not in ID_COLUMNS + ALWAYS_EXCLUDE]
    X = df[cols].apply(pd.to_numeric, errors="coerce").fillna(0.0).reindex(columns=feats, fill_value=0.0)
    probs = model.predict_proba(X)[:, 1]
    has_rf = hasattr(model, "estimators_") and hasattr(model.estimators_[0], "tree_")
    facts = [c for c in ["file_size", "num_objects", "js_count", "auto_to_javascript", "url_count", "link_count",
                         "image_objects", "qr_count", "parser_warnings", "no_producer"] if c in X.columns]

    results = []
    only_one = len(df) == 1
    for i, row in df.reset_index(drop=True).iterrows():
        sha = str(row["sha256"])
        rep = find_report(work, str(row["file"]), sha) or {}
        r = {"name": str(row["file"]), "sha256": sha, "md5": rep.get("md5", ""), "prob": float(probs[i]),
             "level": level(float(probs[i]), a.low, a.high), "summary": rep.get("summary", []),
             "status": rep.get("analysis_status"), "only_one": only_one,
             "key_facts": {c: X.iloc[i][c] for c in facts}}
        if has_rf:
            bias, contrib = rf_contributions(model, X.iloc[i].to_numpy())
            order = np.argsort(contrib)
            up = [(feats[j], X.iloc[i, j], contrib[j]) for j in order[::-1][:a.top] if contrib[j] > 0.002]
            down = [(feats[j], X.iloc[i, j], contrib[j]) for j in order[:a.top] if contrib[j] < -0.002]
            r["explain"] = {"bias": float(bias), "up": up, "down": down}
        results.append(r)

    results.sort(key=lambda r: -r["prob"])
    print("3/3 writing report...")
    counts = {k: sum(1 for r in results if r["level"] == k) for k in ["malicious", "suspicious", "clean"]}
    h = [f"<!doctype html><html><head><meta charset='utf-8'><title>PDF scan report</title><style>{CSS}</style></head><body><div class='wrap'>",
         "<h1>Static PDF malware scan</h1>",
         f"<div class='sub'>{datetime.datetime.now():%Y-%m-%d %H:%M} &middot; model: {E(os.path.basename(os.path.dirname(os.path.abspath(a.model))))} "
         f"({E(str(bundle.get('model_name')))}) &middot; files: {len(results)} &middot; static analysis only: no file was opened or executed</div>",
         f"<p><span class='badge malicious'>{counts['malicious']} malicious</span> <span class='badge suspicious'>{counts['suspicious']} suspicious</span> "
         f"<span class='badge clean'>{counts['clean']} clean</span></p>"]
    if len(results) > 1:
        h.append("<table><tr><th>File</th><th>Verdict</th><th>Score</th></tr>" + "".join(
            f"<tr><td>{E(r['name'])}</td><td><span class='badge {r['level']}'>{r['level']}</span></td><td>{r['prob']:.2f}</td></tr>"
            for r in results) + "</table>")
    h += [file_section(r, a.low, a.high) for r in results]
    h.append("<div class='note'><b>Limits.</b> The detector judges how a PDF is built (scripts, actions, links, structure). "
             "It is strong on exploit-style files and weaker on social-engineering PDFs that contain no script and no link. "
             "A clean verdict is not a guarantee of safety, and a malicious verdict is a strong reason to look closer, not proof.</div>")
    h.append("</div></body></html>")
    out_html = os.path.join(a.out, "report.html")
    with open(out_html, "w", encoding="utf-8") as fh:
        fh.write("\n".join(h))
    pd.DataFrame([{"file": r["name"], "sha256": r["sha256"], "score": round(r["prob"], 4), "verdict": r["level"]}
                  for r in results]).to_csv(os.path.join(a.out, "scan_results.csv"), index=False)
    print(f"Done. Open {out_html}")
    for r in results[:20]:
        print(f"  {r['level']:10} {r['prob']:.2f}  {r['name']}")


if __name__ == "__main__":
    main()
