#!/usr/bin/env python3
"""
modern_features.py - content features for MODERN lure-style PDFs (fake invoices, fake security alerts,
call-this-number scams, link/QR lures). Static only: reads text, links and image layout with PyMuPDF;
nothing is executed. Needs PyMuPDF (already in your analyzer environment).

  python modern_features.py extract <folder> [<folder> ...] --out modern_features.csv [--timeout 40]
  python modern_features.py one <file.pdf>          (prints the features of one file as JSON; used internally)

Each file runs in its own process with a time limit, so a damaged or hostile PDF cannot hang the run.
Output: one row per file with sha256 + ~45 numeric columns named mf_*.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from urllib.parse import urlparse

MAX_PAGES = 5
MAX_TEXT = 60000

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"')\]]+")
DOMAIN_RE = re.compile(r"(?i)\b[a-z0-9][a-z0-9\-]{1,62}(?:\.[a-z0-9\-]{2,63})*\.(?:com|net|org|io|co|info|biz|xyz|top|online|site|club|app|link|click|ru|cn|br|de|fr|es|uk|us|ly|me|cc|shop|live|vip)\b")
EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")
PHONE_CAND = re.compile(r"(?<![\w/])\+?\(?\d[\d\s().\-]{8,}\d(?![\w/])")
DATE_LIKE = re.compile(r"^\s*\d{1,4}[/\-.]\d{1,2}[/\-.]\d{1,4}\s*$")

KW = {
    "urgency": ["urgent", "immediately", "within 24", "within 48", "suspended", "expire", "final notice", "action required",
                "act now", "deactivat", "restricted", "unusual activity", "urgente", "inmediatamente", "dans les 24", "immediatement",
                "imediatamente", "suspendu", "suspendida"],
    "credential": ["password", "verify", "login", "log in", "sign in", "confirm your", "security alert", "security threat",
                   "account", "mot de passe", "vérifi", "verifi", "compte", "sécurité", "securite", "contraseña", "contrasena",
                   "senha", "conta ", "cuenta", "authenticat"],
    "payment": ["invoice", "payment", "receipt", "remittance", "wire", "bank", "purchase order", "balance due", "overdue",
                "quote", "quotation", "facture", "paiement", "factura", "pago", "fatura", "pagamento", "nota fiscal", "nf-e",
                "credit application", "tax", "refund", "remboursement"],
    "delivery": ["parcel", "delivery", "tracking", "shipment", "courier", "dhl", "fedex", "ups ", "colis", "envío", "envio",
                 "entrega", "customs"],
    "support": ["call", "helpline", "support", "toll-free", "toll free", "hotline", "subscription", "renew", "charged",
                "billing", "do not share", "customer service", "geek squad", "appel", "llame", "ligue"],
    "action": ["click here", "click the", "open the", "view document", "view the document", "download", "scan the", "scan this",
               "scan to", "qr code", "review the", "access the", "cliquez", "haga clic", "clique"],
}
BRANDS = ["microsoft", "office 365", "office365", "outlook", "onedrive", "sharepoint", "adobe", "docusign", "dropbox", "paypal",
          "amazon", "apple", "icloud", "google", "netflix", "norton", "mcafee", "geek squad", "wells fargo", "chase", "bank of america",
          "dhl", "fedex", "usps", "linkedin", "facebook", "whatsapp", "binance", "coinbase", "metamask", "docu sign", "zoom", "webmail"]
PRODUCERS = ["skia", "chrom", "canva", "reportlab", "itext", "wkhtmltopdf", "cairo", "fpdf", "tcpdf", "pdflib", "word", "libreoffice",
             "acrobat", "ghostscript", "quartz", "pdfium", "mpdf", "dompdf", "fop", "pdfsharp", "microsoft", "openoffice",
             "photoshop", "illustrator", "indesign", "scanner", "scan", "wps", "sejda", "ilovepdf", "smallpdf", "pypdf", "pdfkit"]

FEATURES = None  # filled by feature_names()


def feature_names():
    names = ["mf_pages", "mf_pages_scanned", "mf_text_chars", "mf_text_chars_per_page", "mf_text_words", "mf_nonascii_ratio",
             "mf_digit_ratio", "mf_upper_ratio", "mf_image_pages", "mf_image_only_pages", "mf_max_image_coverage",
             "mf_images_total", "mf_text_url_count", "mf_text_domain_count", "mf_text_url_not_linked", "mf_link_uri_count",
             "mf_link_unique_hosts", "mf_phone_count", "mf_email_count", "mf_brand_count", "mf_brand_link_mismatch",
             "mf_kw_total", "mf_kw_groups", "mf_qr_word", "mf_ok", "mf_timeout"]
    names += [f"mf_kw_{g}" for g in KW]
    names += ["mf_meta_producer_len", "mf_meta_creator_len", "mf_meta_has_title", "mf_meta_has_author", "mf_meta_has_dates"]
    names += [f"mf_prod_{p}" for p in PRODUCERS]
    return names


def count_phones(text):
    n = 0
    for m in PHONE_CAND.finditer(text):
        s = m.group(0)
        digits = re.sub(r"\D", "", s)
        if not 10 <= len(digits) <= 15 or DATE_LIKE.match(s):
            continue
        if re.search(r"[\s().\-]", s) or s.strip().startswith("+"):
            n += 1
    return n


def text_features(text, link_uris):
    """Everything that can be computed from the page text and the link targets (pure Python, testable)."""
    t = text[:MAX_TEXT]
    low = t.lower()
    f = {}
    n = max(len(t), 1)
    f["mf_text_chars"] = len(t)
    f["mf_text_words"] = len(t.split())
    f["mf_nonascii_ratio"] = sum(1 for c in t if ord(c) > 127) / n
    f["mf_digit_ratio"] = sum(1 for c in t if c.isdigit()) / n
    f["mf_upper_ratio"] = sum(1 for c in t if c.isupper()) / n
    urls = URL_RE.findall(t)
    domains = DOMAIN_RE.findall(t)
    hosts = set()
    for u in link_uris:
        try:
            h = urlparse(u if "://" in u else "http://" + u).hostname
            if h:
                hosts.add(h.lower())
        except Exception:
            pass
    shown = set()
    for u in urls:
        try:
            h = urlparse(u if "://" in u else "http://" + u).hostname
            if h:
                shown.add(h.lower())
        except Exception:
            pass
    shown |= {d.lower() for d in domains}
    f["mf_text_url_count"] = len(urls)
    f["mf_text_domain_count"] = len(set(d.lower() for d in domains))
    f["mf_text_url_not_linked"] = sum(1 for s in shown if not any(s in h or h in s for h in hosts))
    f["mf_link_uri_count"] = len(link_uris)
    f["mf_link_unique_hosts"] = len(hosts)
    f["mf_phone_count"] = count_phones(t)
    f["mf_email_count"] = len(set(m.lower() for m in EMAIL_RE.findall(t)))
    groups = 0
    total = 0
    for g, words in KW.items():
        c = sum(1 for w in words if w in low)
        f[f"mf_kw_{g}"] = c
        total += c
        groups += 1 if c else 0
    f["mf_kw_total"], f["mf_kw_groups"] = total, groups
    brands = [b for b in BRANDS if b in low]
    f["mf_brand_count"] = len(brands)
    f["mf_brand_link_mismatch"] = int(bool(brands) and bool(hosts) and not any(b.replace(" ", "") in h.replace("-", "") for b in brands for h in hosts))
    f["mf_qr_word"] = int("qr" in low or "scan" in low)
    return f


def meta_features(meta):
    meta = meta or {}
    prod = str(meta.get("producer") or "").lower()
    cre = str(meta.get("creator") or "").lower()
    f = {"mf_meta_producer_len": len(prod), "mf_meta_creator_len": len(cre),
         "mf_meta_has_title": int(bool(str(meta.get("title") or "").strip())),
         "mf_meta_has_author": int(bool(str(meta.get("author") or "").strip())),
         "mf_meta_has_dates": int(bool(meta.get("creationDate") or meta.get("modDate")))}
    both = prod + " " + cre
    for p in PRODUCERS:
        f[f"mf_prod_{p}"] = int(p in both)
    return f


def extract_one(path):
    try:
        import pymupdf
    except ImportError:
        import fitz as pymupdf
    out = {k: 0 for k in feature_names()}
    doc = pymupdf.open(path)
    out["mf_pages"] = doc.page_count
    texts, uris = [], []
    img_pages = img_only = images_total = 0
    max_cov = 0.0
    for pno in range(min(doc.page_count, MAX_PAGES)):
        page = doc.load_page(pno)
        try:
            txt = page.get_text() or ""
        except Exception:
            txt = ""
        texts.append(txt)
        try:
            for ln in page.get_links():
                u = ln.get("uri")
                if u:
                    uris.append(str(u))
        except Exception:
            pass
        cov = 0.0
        try:
            area = max(page.rect.width * page.rect.height, 1.0)
            imgs = page.get_images(full=True)
            images_total += len(imgs)
            for im in imgs[:30]:
                try:
                    for r in page.get_image_rects(im[0]):
                        cov += (r.width * r.height) / area
                except Exception:
                    pass
        except Exception:
            pass
        cov = min(cov, 1.0)
        max_cov = max(max_cov, cov)
        if cov > 0.5:
            img_pages += 1
            if len(txt.strip()) < 200:
                img_only += 1
    n = max(len(texts), 1)
    text = "\n".join(texts)
    out.update(text_features(text, uris))
    out["mf_pages_scanned"] = len(texts)
    out["mf_text_chars_per_page"] = out["mf_text_chars"] / n
    out["mf_image_pages"], out["mf_image_only_pages"] = img_pages, img_only
    out["mf_max_image_coverage"], out["mf_images_total"] = max_cov, images_total
    try:
        out.update(meta_features(doc.metadata))
    except Exception:
        pass
    out["mf_ok"] = 1
    doc.close()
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
    cols = ["file", "sha256"] + feature_names()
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
                row["mf_timeout"] = 1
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
