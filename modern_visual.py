#!/usr/bin/env python3
"""
modern_visual.py - page-layout ("what does the first page look like") features for lure-style PDFs.

Many lure PDFs are templates: a big image or a short block of text with a button-like area. This script renders
the first pages of each PDF as a small grayscale/colour picture with PyMuPDF and measures simple layout numbers
(ink share, colourfulness, edges, text-line count, blank margins, large dark blocks, blank pages ...).
Nothing is executed: PyMuPDF only draws the page, it never runs JavaScript. Each file is rendered in its own
process with a time limit, so a broken file cannot stop the run. Run it only inside the isolated VM.

  python modern_visual.py extract <folder> [<folder> ...] --out visual.csv [--timeout 40]
  python modern_visual.py one <file.pdf>        (prints the features of one file as JSON)
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys

import numpy as np

NAMES = ["vf_ink", "vf_dark_fill", "vf_white", "vf_gray_mean", "vf_gray_std", "vf_hist_entropy", "vf_colorful",
         "vf_edge", "vf_rows_ink", "vf_cols_ink", "vf_lines", "vf_top_bottom", "vf_left_right", "vf_margin_blank",
         "vf_big_block", "vf_aspect", "vf_pages_blank", "vf_pages_rendered", "vf_ok", "vf_timeout"]
WIDTH = 300          # rendered width in pixels
MAX_PAGES = 3


def layout_features(gray, rgb):
    """gray: HxW uint8, rgb: HxWx3 uint8 -> dict of layout numbers for one page picture."""
    g = gray.astype(np.float32)
    h, w = g.shape
    ink = g < 128
    f = {}
    f["vf_ink"] = float(ink.mean())
    f["vf_dark_fill"] = float((g < 60).mean())
    f["vf_white"] = float((g > 245).mean())
    f["vf_gray_mean"] = float(g.mean() / 255.0)
    f["vf_gray_std"] = float(g.std() / 255.0)
    hist, _ = np.histogram(g, bins=16, range=(0, 255))
    p = hist[hist > 0] / hist.sum()
    f["vf_hist_entropy"] = float(-(p * np.log2(p)).sum())
    spread = rgb.max(axis=2).astype(np.int16) - rgb.min(axis=2).astype(np.int16)
    f["vf_colorful"] = float((spread > 30).mean())
    gx = np.abs(np.diff(g, axis=1))[:-1, :]
    gy = np.abs(np.diff(g, axis=0))[:, :-1]
    f["vf_edge"] = float(((gx + gy) > 60).mean())
    rows = ink.mean(axis=1) > 0.005
    cols = ink.mean(axis=0) > 0.005
    f["vf_rows_ink"] = float(rows.mean())
    f["vf_cols_ink"] = float(cols.mean())
    f["vf_lines"] = float((np.diff(rows.astype(np.int8)) == 1).sum() / max(h, 1) * 100.0)  # text-line starts per 100 rows
    t, b = ink[: h // 3].mean(), ink[-(h // 3):].mean()
    f["vf_top_bottom"] = float((t + 1e-4) / (b + 1e-4))
    l, r = ink[:, : w // 3].mean(), ink[:, -(w // 3):].mean()
    f["vf_left_right"] = float((l + 1e-4) / (r + 1e-4))
    mh, mw = max(h // 10, 1), max(w // 10, 1)
    frame = np.ones_like(ink, dtype=bool)
    frame[mh:-mh, mw:-mw] = False
    f["vf_margin_blank"] = float(1.0 - ink[frame].mean()) if frame.any() else 1.0
    dense = ink.mean(axis=1) > 0.5
    best = run = 0
    for v in dense:
        run = run + 1 if v else 0
        best = max(best, run)
    f["vf_big_block"] = float(best / max(h, 1))
    f["vf_aspect"] = float(w / max(h, 1))
    return f


def extract_one(path):
    import fitz  # PyMuPDF
    out = {k: 0.0 for k in NAMES}
    doc = fitz.open(path)
    if doc.needs_pass:
        return out
    n = min(len(doc), MAX_PAGES)
    blank = 0
    first = None
    for i in range(n):
        page = doc[i]
        zoom = WIDTH / max(page.rect.width, 1.0)
        pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom), colorspace=fitz.csRGB, alpha=False)
        rgb = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
        gray = (0.299 * rgb[..., 0] + 0.587 * rgb[..., 1] + 0.114 * rgb[..., 2]).astype(np.uint8)
        if (gray > 245).mean() > 0.995:
            blank += 1
        if first is None:
            first = layout_features(gray, rgb)
    if first is None:
        return out
    out.update(first)
    out["vf_pages_blank"] = blank / max(n, 1)
    out["vf_pages_rendered"] = float(n)
    out["vf_ok"] = 1.0
    return out


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_extract(args):
    import csv
    files = []
    for folder in args.folders:
        for root, _, names in os.walk(folder):
            files += [os.path.join(root, n) for n in sorted(names)]
    cols = ["file", "sha256"] + NAMES
    with open(args.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for i, p in enumerate(files, 1):
            row = {k: 0 for k in cols}
            row["file"], row["sha256"] = os.path.basename(p), sha256_of(p)
            try:
                r = subprocess.run([sys.executable, os.path.abspath(__file__), "one", p], capture_output=True,
                                   text=True, timeout=args.timeout)
                if r.returncode == 0 and r.stdout.strip():
                    row.update(json.loads(r.stdout.strip().splitlines()[-1]))
            except subprocess.TimeoutExpired:
                row["vf_timeout"] = 1
            except Exception:
                pass
            w.writerow(row)
            if i % 50 == 0 or i == len(files):
                print(f"  {i}/{len(files)}", flush=True)
                fh.flush()
    print(f"Saved {args.out} ({len(files)} files)")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("extract")
    e.add_argument("folders", nargs="+")
    e.add_argument("--out", required=True)
    e.add_argument("--timeout", type=int, default=40)
    o = sub.add_parser("one")
    o.add_argument("file")
    a = ap.parse_args()
    if a.cmd == "one":
        print(json.dumps(extract_one(a.file)))
    else:
        run_extract(a)


if __name__ == "__main__":
    main()
