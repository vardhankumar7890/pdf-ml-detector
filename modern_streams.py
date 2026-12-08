#!/usr/bin/env python3
"""
modern_streams.py - look INSIDE the decoded streams of a PDF (nothing is executed, only counted).

The analyzer's features describe objects, actions, links and text. This script decodes every stream (Flate, LZW,
ASCII85, ... stacked filters included) and measures what is in the bytes: filter chains, image and font types,
randomness, unprintable bytes, program headers (MZ, ELF, OLE, ZIP), NOP runs, %u escapes, long hex or base64
blobs, and script words. A file that hides its payload inside a stream shows up here and not in the other features.

  python modern_streams.py extract <folder> [<folder> ...] --out streams.csv [--timeout 60] [--workers 4]
  python modern_streams.py one <file>
"""
import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

MAX_STREAM = 20 * 1024 * 1024     # raw streams above this are counted but not decoded
MAX_LOOK = 2 * 1024 * 1024        # only the first 2 MB of a decoded stream are examined
MAX_STREAMS = 20000

NAMES = ["sf_streams", "sf_filtered_share", "sf_multi_filter_share", "sf_max_filters", "sf_decode_fail",
         "sf_decode_fail_share", "sf_jbig2", "sf_jpx", "sf_ccitt", "sf_dct", "sf_flate", "sf_lzw", "sf_ascii85",
         "sf_asciihex", "sf_runlength", "sf_crypt", "sf_images", "sf_fonts", "sf_embedded", "sf_objstm",
         "sf_xml", "sf_max_entropy", "sf_mean_text_entropy", "sf_nonprint_max", "sf_nonprint_mean",
         "sf_max_decoded_log", "sf_total_decoded_log", "sf_max_ratio_log", "sf_huge_ratio", "sf_pe", "sf_elf",
         "sf_ole", "sf_zip", "sf_rtf", "sf_nop_run", "sf_percent_u", "sf_hex_blob", "sf_b64_blob",
         "sf_script_words", "sf_objects", "sf_objstm_object_share", "sf_ok", "sf_timeout"]

FILTERS = {"/JBIG2Decode": "sf_jbig2", "/JPXDecode": "sf_jpx", "/CCITTFaxDecode": "sf_ccitt", "/DCTDecode": "sf_dct",
           "/FlateDecode": "sf_flate", "/Fl": "sf_flate", "/LZWDecode": "sf_lzw", "/ASCII85Decode": "sf_ascii85",
           "/ASCIIHexDecode": "sf_asciihex", "/RunLengthDecode": "sf_runlength", "/Crypt": "sf_crypt"}
HEX = re.compile(rb"[0-9A-Fa-f\s]{400,}")
B64 = re.compile(rb"[A-Za-z0-9+/=]{400,}")
NOP = re.compile(rb"\x90{16,}")
PCT_U = re.compile(rb"%u[0-9A-Fa-f]{4}")
SCRIPT = re.compile(rb"eval\(|unescape\(|String\.fromCharCode|app\.launchURL|exportDataObject|this\.getField|util\.printf|"
                    rb"Collab\.|spell\.|getAnnots|new Array\(")


def entropy(b):
    if not b:
        return 0.0
    import numpy as np
    c = np.bincount(np.frombuffer(b, dtype=np.uint8), minlength=256)
    p = c[c > 0] / len(b)
    return float(-(p * np.log2(p)).sum())


def nonprintable(b):
    import numpy as np
    a = np.frombuffer(b, dtype=np.uint8)
    ok = (a == 9) | (a == 10) | (a == 13) | ((a >= 32) & (a <= 126))
    return float(1.0 - ok.mean()) if len(a) else 0.0


def extract_one(path):
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
    import pikepdf
    out = {k: 0.0 for k in NAMES}
    pdf = pikepdf.open(path, suppress_warnings=True)
    n = filtered = multi = fail = nobj = inobjstm = 0
    max_f = 0
    ents, texts_ent, nps = [], [], []
    max_dec = total = 0
    max_ratio = 0.0
    huge = 0
    for obj in pdf.objects:
        nobj += 1
        if not isinstance(obj, pikepdf.Stream):
            continue
        n += 1
        if n > MAX_STREAMS:
            break
        d = obj
        flt = d.get("/Filter")
        if flt is None:
            names = []
        elif isinstance(flt, pikepdf.Array):
            names = [str(x) for x in flt]
        else:
            names = [str(flt)]
        if names:
            filtered += 1
        if len(names) >= 2:
            multi += 1
        max_f = max(max_f, len(names))
        for nm in names:
            if nm in FILTERS:
                out[FILTERS[nm]] += 1
        sub = str(d.get("/Subtype", "")) if d.get("/Subtype") is not None else ""
        typ = str(d.get("/Type", "")) if d.get("/Type") is not None else ""
        is_img = sub == "/Image"
        is_font = ("/Length1" in d) or sub in ("/Type1C", "/CIDFontType0C", "/OpenType")
        is_emb = typ == "/EmbeddedFile"
        if is_img:
            out["sf_images"] += 1
        if is_font:
            out["sf_fonts"] += 1
        if is_emb:
            out["sf_embedded"] += 1
        if typ == "/ObjStm":
            out["sf_objstm"] += 1
            inobjstm += int(d.get("/N", 0))
        if sub == "/XML":
            out["sf_xml"] += 1
        try:
            raw_len = len(d.read_raw_bytes()) if int(d.get("/Length", 0)) < MAX_STREAM else MAX_STREAM
            if raw_len >= MAX_STREAM:
                continue
            data = d.read_bytes()
        except Exception:
            fail += 1
            continue
        L = len(data)
        max_dec = max(max_dec, L)
        total += L
        if raw_len > 0:
            r = L / raw_len
            max_ratio = max(max_ratio, r)
            if r > 100 and L > 100000:
                huge += 1
        look = data[:MAX_LOOK]
        if L >= 256:
            e = entropy(look)
            ents.append(e)
            if not (is_img or is_font or is_emb):
                texts_ent.append(e)
                nps.append(nonprintable(look))
        if look[:2] == b"MZ" or b"This program cannot be run" in look:
            out["sf_pe"] += 1
        if look[:4] == b"\x7fELF":
            out["sf_elf"] += 1
        if look[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            out["sf_ole"] += 1
        if look[:4] == b"PK\x03\x04":
            out["sf_zip"] += 1
        if look[:5] == b"{\\rtf":
            out["sf_rtf"] += 1
        if not (is_img or is_font):
            out["sf_nop_run"] += len(NOP.findall(look))
            out["sf_percent_u"] += len(PCT_U.findall(look))
            out["sf_hex_blob"] += len(HEX.findall(look))
            out["sf_b64_blob"] += len(B64.findall(look))
            out["sf_script_words"] += len(SCRIPT.findall(look))
    out["sf_streams"] = float(n)
    out["sf_filtered_share"] = filtered / max(n, 1)
    out["sf_multi_filter_share"] = multi / max(n, 1)
    out["sf_max_filters"] = float(max_f)
    out["sf_decode_fail"] = float(fail)
    out["sf_decode_fail_share"] = fail / max(n, 1)
    out["sf_max_entropy"] = max(ents) if ents else 0.0
    out["sf_mean_text_entropy"] = sum(texts_ent) / len(texts_ent) if texts_ent else 0.0
    out["sf_nonprint_max"] = max(nps) if nps else 0.0
    out["sf_nonprint_mean"] = sum(nps) / len(nps) if nps else 0.0
    out["sf_max_decoded_log"] = math.log10(max_dec + 1)
    out["sf_total_decoded_log"] = math.log10(total + 1)
    out["sf_max_ratio_log"] = math.log10(max_ratio + 1)
    out["sf_huge_ratio"] = float(huge)
    out["sf_objects"] = float(nobj)
    out["sf_objstm_object_share"] = inobjstm / max(nobj, 1)
    out["sf_ok"] = 1.0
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
    try:
        r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "one", p], capture_output=True, text=True,
                           timeout=timeout)
        if r.returncode == 0 and r.stdout.strip():
            row.update(json.loads(r.stdout.strip().splitlines()[-1]))
    except subprocess.TimeoutExpired:
        row["sf_timeout"] = 1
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
    with open(a.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    ok = sum(1 for r in rows if r["sf_ok"])
    print(f"Saved {a.out} ({len(files)} files, {ok} read, {len(files) - ok} failed or timed out)")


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
