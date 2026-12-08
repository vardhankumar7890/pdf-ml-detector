#!/usr/bin/env python3
"""
modern_ocr.py - read the TEXT INSIDE page pictures (OCR) and turn it into lure-wording features.

Why: many recent lure PDFs are one picture saying "your invoice is ready, call this number" or "scan to verify".
There is no link and no script, and the PDF has no text layer, so the earlier features see nothing.
OCR turns the picture into words, and the words are counted (urgency, payment, account, contact, brand names,
phone numbers, money amounts). Only the first MAX_PAGES pages are read.

Needs: tesseract-ocr (apt) and pytesseract (pip). No network is used while reading files.

  python modern_ocr.py extract <folder> [<folder> ...] --out ocr.csv [--timeout 60] [--workers 4]
  python modern_ocr.py one <file>
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

MAX_PAGES = 2
WIDTH = 1200

WORDS = {
    "urgent": ["urgent", "immediately", "expire", "expires", "suspended", "final notice", "within 24", "act now",
               "last chance", "locked", "deactivat", "unauthorized"],
    "pay": ["invoice", "payment", "paid", "amount due", "receipt", "order", "subscription", "renew", "charged",
            "refund", "billing", "transaction", "purchase", "balance"],
    "acct": ["password", "verify", "login", "log in", "sign in", "account", "secure", "confirm", "credentials",
             "security alert"],
    "action": ["call", "phone", "support", "helpline", "toll free", "toll-free", "scan", "qr", "click", "download",
               "open", "view document", "review", "contact us", "customer service"],
    "brand": ["paypal", "microsoft", "adobe", "docusign", "amazon", "norton", "mcafee", "geek squad", "apple", "bank",
              "dhl", "fedex", "usps", "netflix", "office 365", "outlook", "dropbox", "google", "wells fargo",
              "chase", "coinbase", "binance", "ups"],
}
PHONE = re.compile(r"(?:\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}")
MONEY = re.compile(r"[$€£]\s?\d[\d,]*(?:\.\d{2})?")
EMAIL = re.compile(r"[\w.\-]+@[\w\-]+\.[a-z]{2,}", re.I)
NAMES = (["of_chars", "of_words", "of_image_only_pages", "of_phone", "of_money", "of_email", "of_digit_ratio",
          "of_upper_ratio", "of_ok", "of_timeout"] + [f"of_{k}" for k in WORDS] + [f"of_{k}_ratio" for k in WORDS])


def text_features(text):
    t = text.lower()
    words = re.findall(r"[a-z0-9']+", t)
    f = {"of_chars": float(len(text.strip())), "of_words": float(len(words))}
    letters = [c for c in text if c.isalpha()]
    f["of_digit_ratio"] = sum(c.isdigit() for c in text) / max(len(text), 1)
    f["of_upper_ratio"] = (sum(c.isupper() for c in letters) / len(letters)) if letters else 0.0
    f["of_phone"] = float(len(PHONE.findall(text)))
    f["of_money"] = float(len(MONEY.findall(text)))
    f["of_email"] = float(len(EMAIL.findall(text)))
    for k, lst in WORDS.items():
        n = sum(t.count(w) for w in lst)
        f[f"of_{k}"] = float(n)
        f[f"of_{k}_ratio"] = n / max(len(words), 1)
    return f


def extract_one(path):
    import fitz
    import numpy as np
    import pytesseract
    from PIL import Image
    out = {k: 0.0 for k in NAMES}
    doc = fitz.open(path)
    if doc.needs_pass:
        return out
    texts, image_only = [], 0
    for i in range(min(len(doc), MAX_PAGES)):
        page = doc[i]
        zoom = WIDTH / max(page.rect.width, 1.0)
        pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom), colorspace=fitz.csGRAY, alpha=False)
        img = Image.fromarray(np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width))
        if len(page.get_text().strip()) < 20:
            image_only += 1
        texts.append(pytesseract.image_to_string(img, config="--psm 3"))
    out.update(text_features("\n".join(texts)))
    out["of_image_only_pages"] = float(image_only)
    out["of_ok"] = 1.0
    return out


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_one_file(p, timeout):
    row = {k: 0 for k in ["file", "sha256"] + NAMES}
    row["file"], row["sha256"] = os.path.basename(p), sha256_of(p)
    env = dict(os.environ, OMP_THREAD_LIMIT="1")
    try:
        r = subprocess.run([sys.executable, os.path.abspath(__file__), "one", p], capture_output=True, text=True,
                           timeout=timeout, env=env)
        if r.returncode == 0 and r.stdout.strip():
            row.update(json.loads(r.stdout.strip().splitlines()[-1]))
    except subprocess.TimeoutExpired:
        row["of_timeout"] = 1
    except Exception:
        pass
    return row


def run_extract(a):
    import csv
    files = []
    for folder in a.folders:
        for root, _, names in os.walk(folder):
            files += [os.path.join(root, n) for n in sorted(names)]
    cols = ["file", "sha256"] + NAMES
    rows = []
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for i, row in enumerate(ex.map(lambda p: run_one_file(p, a.timeout), files), 1):
            rows.append(row)
            if i % 50 == 0 or i == len(files):
                print(f"  {i}/{len(files)}", flush=True)
    with open(a.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    ok = sum(1 for r in rows if r["of_ok"])
    print(f"Saved {a.out} ({len(files)} files, {ok} read by OCR, {len(files) - ok} failed or timed out)")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("extract")
    e.add_argument("folders", nargs="+")
    e.add_argument("--out", required=True)
    e.add_argument("--timeout", type=int, default=60)
    e.add_argument("--workers", type=int, default=4)
    o = sub.add_parser("one")
    o.add_argument("file")
    a = ap.parse_args()
    if a.cmd == "one":
        print(json.dumps(extract_one(a.file)))
    else:
        run_extract(a)


if __name__ == "__main__":
    main()
