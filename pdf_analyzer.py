#!/usr/bin/env python3
"""
pdf_analyzer.py  (v2.2) - Static analysis of PDF files (steps 1-5) for malicious PDF detection.

  Step 1  Raw file checks        header, %%EOF markers, junk before/after
  Step 2  Structure              xref tables/streams, /Prev chain, offsets, /Size,
                                 duplicate objects, stream /Length, hex-escaped names
  Step 3  Parse every object     decompress streams, unpack object streams (via pikepdf/qpdf)
  Step 4  Reference graph        edges with keys, orphans, broken refs, trigger -> payload paths
  Step 5  Content extraction     JavaScript (+ beautified + statically deobfuscated), XFA scripts,
                                 URLs, launch actions, embedded files, page text, hidden text,
                                 document data that scripts can read, metadata,
                                 image checks (appended data, embedded files, rare decoders,
                                 size mismatches, invalid headers, unused images),
                                 QR codes on the first pages (decoded statically, URLs analyzed)

Outputs (in the output folder):
  features.csv                  one row of numeric features per PDF   -> for the ML model
  reports/<name>_report.json    full structure + per-object results    -> for humans / the report UI

Every input file gets a row, even if analysis times out, crashes or the file is too large.
Check the columns  analysis_complete / analysis_timeout / analyzer_crashed / file_too_large
and send incomplete files to the sandbox or "needs review".

Usage:
  python pdf_analyzer.py sample.pdf -o out/
  python pdf_analyzer.py samples_dir/ -o out/ --label malicious
  python pdf_analyzer.py clean_dir/   -o out/ --label clean       (appends to the same features.csv)
  python pdf_analyzer.py x.pdf --config my_config.json

Lists (brands, free hosting, patterns, ...) and limits live in config.json next to this script.
Optional lists (loaded only if present, paths relative to config.json):
  lists/top_sites.csv   "rank,domain" per line, e.g. the Tranco list
  lists/phish_feed.txt  one phishing URL or domain per line, e.g. from PhishTank/OpenPhish

Requires: pip install pikepdf        Optional: pip install jsbeautifier
Safety: nothing from the PDF is ever executed. JavaScript is deobfuscated only by text rewriting.
Run it inside your VM anyway when handling real malware samples.
"""

import argparse
import base64
import binascii
import csv
import hashlib
import json
import math
import mmap
import multiprocessing as mp
import os
import re
import signal
import sys
import time
import zlib
from collections import Counter, deque
from urllib.parse import urlparse, unquote

try:
    import pikepdf
except ImportError:
    sys.exit("pikepdf is required:  pip install pikepdf")

try:
    import jsbeautifier
except ImportError:
    jsbeautifier = None

try:  # PyMuPDF: more accurate page text (from pdf_extractor.py v1). Optional.
    import pymupdf
except ImportError:
    try:
        import fitz as pymupdf
    except ImportError:
        pymupdf = None

try:  # OpenCV: QR code decoding on rendered pages. Optional (pip install opencv-python-headless).
    import cv2
    import numpy as np
except ImportError:
    cv2 = None

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# --------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------
CFG = {}
CFG_INFO = {}
LIMIT = {}
TOP_SITES = set()
PHISH_FEED = set()


def load_config(path=None):
    global CFG, LIMIT, CFG_INFO, TOP_SITES, PHISH_FEED
    path = path or os.path.join(SCRIPT_DIR, "config.json")
    if not os.path.exists(path):
        sys.exit(f"config file not found: {path}")
    raw = open(path, "rb").read()
    CFG = json.loads(raw)
    LIMIT = CFG["limits"]
    CFG_INFO = {"config_file": os.path.abspath(path), "config_version": CFG.get("config_version"),
                "config_sha256": hashlib.sha256(raw).hexdigest(),
                "top_sites_loaded": 0, "phish_feed_loaded": 0,
                "jsbeautifier_available": jsbeautifier is not None,
                "pymupdf_available": pymupdf is not None, "opencv_available": cv2 is not None}
    base = os.path.dirname(os.path.abspath(path))
    ext = CFG.get("external_lists", {})
    ts = ext.get("top_sites_file")
    if ts and os.path.exists(os.path.join(base, ts)):
        lim = int(ext.get("top_sites_limit", 100000))
        with open(os.path.join(base, ts), encoding="utf-8", errors="ignore") as fh:
            for i, line in enumerate(fh):
                if i >= lim:
                    break
                dom = line.strip().split(",")[-1].strip().lower()
                if dom:
                    TOP_SITES.add(dom)
        CFG_INFO["top_sites_loaded"] = len(TOP_SITES)
    pf = ext.get("phish_feed_file")
    if pf and os.path.exists(os.path.join(base, pf)):
        with open(os.path.join(base, pf), encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                v = line.strip().lower()
                if v and not v.startswith("#"):
                    PHISH_FEED.add(v.rstrip("/"))
                    h = urlparse(v if "://" in v else "http://" + v).hostname
                    if h and "/" not in v.split("://")[-1].rstrip("/"):
                        PHISH_FEED.add(h)  # entries that are only a domain
        CFG_INFO["phish_feed_loaded"] = len(PHISH_FEED)


# --------------------------------------------------------------------------------------
# Limit tracking (item 14): every limit that stopped part of the analysis is recorded
# --------------------------------------------------------------------------------------
LIMITS_HIT = []


def limit_hit(name, value, detail="", kind="analysis"):
    """kind='analysis' means something was NOT checked; kind='storage' only shortened the report."""
    if len(LIMITS_HIT) < 500:
        LIMITS_HIT.append({"limit": name, "value": value, "detail": str(detail)[:200], "kind": kind})


class AnalysisTimeout(Exception):
    pass


def _timeout_handler(signum, frame):
    raise AnalysisTimeout()


# --------------------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------------------
def entropy(data) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in counts.values()), 3)


def clip(text, limit=None, what="text"):
    limit = limit or LIMIT["report_text_limit"]
    if text is None:
        return None
    if len(text) <= limit:
        return text
    limit_hit("report_text_limit", limit, f"{what} ({len(text)} chars) shortened in report", kind="storage")
    return text[:limit] + f"... [truncated, {len(text)} chars total]"


def clean_text(s: str) -> str:
    """Remove lone surrogates so the report can be written as UTF-8."""
    return s.encode("utf-8", "surrogatepass").decode("utf-8", "replace")


def decode_pdf_name(name: bytes) -> bytes:
    """Resolve #xx escapes in a PDF name:  /J#61vaScript -> /JavaScript"""
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), name)


def pdf_string_to_text(value) -> str:
    """Convert a pikepdf String/bytes to readable text (handles UTF-16 BOMs)."""
    if isinstance(value, pikepdf.String):
        raw = bytes(value)
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        return str(value)
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    return raw.decode("latin-1", errors="replace")


def file_magic(data: bytes) -> str:
    sigs = [(b"MZ", "windows_executable"), (b"\x7fELF", "elf_executable"),
            (b"PK\x03\x04", "zip_or_office_openxml"), (b"\xd0\xcf\x11\xe0", "ole_office_legacy"),
            (b"%PDF", "pdf"), (b"{\\rtf", "rtf"), (b"Rar!", "rar"), (b"7z\xbc\xaf", "7zip"),
            (b"\x1f\x8b", "gzip"), (b"CWS", "flash"), (b"FWS", "flash"), (b"ZWS", "flash"),
            (b"#!", "script_shebang")]
    for sig, name in sigs:
        if data.startswith(sig):
            return name
    head = data[:512].lower()
    if b"<html" in head or b"<!doctype html" in head or b"<script" in head:
        return "html"
    return "unknown"


def safe_flate(raw: bytes, obj_id=None):
    limit = LIMIT["max_decoded_stream"]
    d = zlib.decompressobj()
    out = d.decompress(raw, limit)
    truncated = bool(d.unconsumed_tail)
    if truncated:
        limit_hit("max_decoded_stream", limit, f"stream {obj_id} decompression stopped")
    return out, truncated


# --------------------------------------------------------------------------------------
# STEP 1: raw file checks
# --------------------------------------------------------------------------------------
def step1_raw(data) -> dict:
    header_offset = data.find(b"%PDF-")
    version = None
    if header_offset >= 0:
        m = re.match(rb"%PDF-(\d\.\d)", data[header_offset:header_offset + 8])
        version = m.group(1).decode() if m else None
    eof_positions = [m.start() for m in re.finditer(rb"%%EOF", data)]
    trailing = len(data[eof_positions[-1] + 5:].strip()) if eof_positions else 0
    sample = data[:5_000_000] if len(data) > 5_000_000 else data
    return {
        "file_size": len(data),
        "header_found": header_offset >= 0,
        "header_offset": header_offset,          # >0 means junk before %PDF
        "pdf_version": version,
        "header_in_first_1024": 0 <= header_offset < 1024,
        "eof_count": len(eof_positions),
        "eof_positions": eof_positions[:100],
        "bytes_after_last_eof": trailing,        # >0 means data appended after %%EOF
        "file_entropy": entropy(bytes(sample)),
    }


# --------------------------------------------------------------------------------------
# STEP 2: structure (raw, independent of pikepdf so repairs don't hide problems)
# --------------------------------------------------------------------------------------
OBJ_RE = re.compile(rb"(?<![0-9])(\d{1,10})[ \t\r\n\f\x00]+(\d{1,5})[ \t\r\n\f\x00]+obj\b")


def raw_object_scan(data):
    found = {}
    for m in OBJ_RE.finditer(data):
        found.setdefault(int(m.group(1)), []).append((int(m.group(2)), m.start()))
    return found


def raw_object_body(data, offset: int, max_len=2_000_000) -> bytes:
    end = data.find(b"endobj", offset, offset + max_len)
    return data[offset:end if end != -1 else offset + 2000]


def parse_classic_xref(data, offset: int):
    entries = []
    pos = offset + 4
    sub_re = re.compile(rb"\s*(\d+)\s+(\d+)[ \t]*\r?\n?")
    ent_re = re.compile(rb"\s*(\d{10})\s(\d{5})\s([nf])")
    while True:
        tr = re.match(rb"\s*trailer", data[pos:pos + 50])
        if tr:
            pos += tr.end()
            break
        m = sub_re.match(data, pos)
        if not m:
            break
        first, count = int(m.group(1)), int(m.group(2))
        pos = m.end()
        for i in range(min(count, 1_000_000)):
            e = ent_re.match(data, pos)
            if not e:
                break
            entries.append((first + i, int(e.group(1)), int(e.group(2)), e.group(3).decode()))
            pos = e.end()
    tend = data.find(b"startxref", pos)
    trailer = data[pos:tend if tend != -1 else pos + 4000]
    return entries, trailer


def decode_xref_stream(data, offset: int):
    body = raw_object_body(data, offset)
    sm = re.search(rb"stream\r?\n", body)
    dict_bytes = body[:sm.start()] if sm else body[:4000]
    if not sm:
        return None, dict_bytes
    w = re.search(rb"/W\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s*\]", dict_bytes)
    if not w:
        return None, dict_bytes
    widths = [int(x) for x in w.groups()]
    size_m = re.search(rb"/Size\s+(\d+)", dict_bytes)
    size = int(size_m.group(1)) if size_m else 0
    idx_m = re.search(rb"/Index\s*\[([\d\s]+)\]", dict_bytes)
    if idx_m:
        nums = [int(x) for x in idx_m.group(1).split()]
        index = list(zip(nums[0::2], nums[1::2]))
    else:
        index = [(0, size)]
    raw = body[sm.end():]
    es = raw.rfind(b"endstream")
    raw = raw[:es] if es != -1 else raw
    try:
        dec, _ = safe_flate(raw, "xref") if b"/FlateDecode" in dict_bytes else (raw, False)
    except zlib.error:
        return None, dict_bytes
    rowlen = sum(widths)
    pred = re.search(rb"/Predictor\s+(\d+)", dict_bytes)
    if pred and int(pred.group(1)) >= 10:  # PNG predictors: each row starts with a filter byte
        cols_m = re.search(rb"/Columns\s+(\d+)", dict_bytes)
        cols = int(cols_m.group(1)) if cols_m else rowlen
        out, prev = bytearray(), bytearray(cols)
        for i in range(0, len(dec), cols + 1):
            ftype, row = dec[i], bytearray(dec[i + 1:i + 1 + cols])
            if len(row) < cols:
                break
            for j in range(cols):
                left = row[j - 1] if j > 0 else 0
                up = prev[j]
                ul = prev[j - 1] if j > 0 else 0
                if ftype == 1:
                    row[j] = (row[j] + left) & 0xFF
                elif ftype == 2:
                    row[j] = (row[j] + up) & 0xFF
                elif ftype == 3:
                    row[j] = (row[j] + (left + up) // 2) & 0xFF
                elif ftype == 4:
                    p = left + up - ul
                    pa, pb, pc = abs(p - left), abs(p - up), abs(p - ul)
                    row[j] = (row[j] + (left if pa <= pb and pa <= pc else up if pb <= pc else ul)) & 0xFF
            out += row
            prev = row
        dec = bytes(out)
    entries, pos = [], 0

    def field(b, width, default):
        return int.from_bytes(b, "big") if width else default

    for first, count in index:
        for i in range(count):
            if pos + rowlen > len(dec):
                break
            row = dec[pos:pos + rowlen]
            pos += rowlen
            t = field(row[:widths[0]], widths[0], 1)
            f2 = field(row[widths[0]:widths[0] + widths[1]], widths[1], 0)
            f3 = field(row[widths[0] + widths[1]:], widths[2], 0)
            entries.append((first + i, f2, f3, {0: "f", 1: "n", 2: "c"}.get(t, "?")))
    return entries, dict_bytes


def step2_structure(data) -> dict:
    res = {"xref_sections": [], "errors": [], "xref_section_limit_hit": False}
    startxrefs = [int(x) for x in re.findall(rb"startxref\s+(\d+)", data)]
    res["startxref_values"] = startxrefs[:100]
    raw_objs = raw_object_scan(data)

    visited, queue = set(), [startxrefs[-1]] if startxrefs else []
    all_entries, compressed_in = {}, {}
    while queue:
        if len(res["xref_sections"]) >= LIMIT["max_xref_sections"]:
            res["xref_section_limit_hit"] = True
            limit_hit("max_xref_sections", LIMIT["max_xref_sections"], f"{len(queue)} more section(s) not followed")
            break
        off = queue.pop(0)
        if off in visited:
            res["errors"].append(f"xref loop at offset {off}")
            continue
        visited.add(off)
        section = {"offset": off, "type": None, "entries": 0, "valid_offset": True}
        if off >= len(data):
            section["valid_offset"] = False
            res["errors"].append(f"startxref/Prev points past end of file ({off})")
            res["xref_sections"].append(section)
            continue
        chunk = data[off:off + 40]
        if chunk.lstrip().startswith(b"xref"):
            section["type"] = "table"
            entries, trailer = parse_classic_xref(data, off + (len(chunk) - len(chunk.lstrip())))
        elif re.match(rb"\s*\d+\s+\d+\s+obj", chunk):
            section["type"] = "stream"
            entries, trailer = decode_xref_stream(data, off)
            if entries is None:
                res["errors"].append(f"could not decode xref stream at {off}")
                entries = []
        else:
            section["type"] = "invalid"
            section["valid_offset"] = False
            res["errors"].append(f"no xref found at offset {off}: {bytes(chunk[:20])!r}")
            res["xref_sections"].append(section)
            continue
        sec_idx = len(res["xref_sections"])
        section["entries"] = len(entries)
        for objnum, f2, gen, flag in entries:
            all_entries.setdefault(objnum, []).append((sec_idx, f2, gen, flag))
            if flag == "c":
                compressed_in[objnum] = f2
        for key in (b"Size", b"Root", b"Info", b"Encrypt", b"ID", b"XRefStm"):
            section[f"has_{key.decode()}"] = bool(re.search(rb"/" + key + rb"\b", trailer))
        sz = re.search(rb"/Size\s+(\d+)", trailer)
        section["declared_size"] = int(sz.group(1)) if sz else None
        prev = re.search(rb"/Prev\s+(\d+)", trailer)
        section["prev"] = int(prev.group(1)) if prev else None
        if prev:
            queue.append(int(prev.group(1)))
        xs = re.search(rb"/XRefStm\s+(\d+)", trailer)
        if xs:
            queue.append(int(xs.group(1)))
        res["xref_sections"].append(section)

    mismatches, checked = [], 0
    for objnum, lst in all_entries.items():
        sec_idx, f2, gen, flag = min(lst, key=lambda x: x[0])  # newest definition, like a reader
        if flag != "n":
            continue
        checked += 1
        head = data[f2:f2 + 40]
        if not re.match(rb"\s*" + str(objnum).encode() + rb"\s+" + str(gen).encode() + rb"\s+obj", head):
            mismatches.append({"object": objnum, "xref_offset": f2, "found": bytes(head[:20]).decode("latin-1")})
    res["offsets_checked"] = checked
    res["offset_mismatches"] = mismatches[:500]
    res["offset_mismatch_count"] = len(mismatches)

    redefined = [n for n, lst in all_entries.items() if len([x for x in lst if x[3] in ("n", "c")]) > 1]
    res["objects_redefined_in_updates"] = sorted(redefined)[:500]
    res["objects_redefined_count"] = len(redefined)

    added_by_updates = {}
    if len(res["xref_sections"]) > 1:
        oldest = len(res["xref_sections"]) - 1
        for objnum, lst in all_entries.items():
            for sec_idx, f2, gen, flag in lst:
                if sec_idx != oldest and flag == "n" and f2 < len(data):
                    body = decode_pdf_name(raw_object_body(data, f2, 200_000))
                    added_by_updates[objnum] = [k for k in ("/OpenAction", "/AA", "/JS", "/JavaScript",
                                                            "/Launch", "/URI", "/EmbeddedFile")
                                                if k.encode() in body]
    res["objects_added_by_updates"] = {str(k): v for k, v in sorted(added_by_updates.items())[:500]}

    dup_defs = {n: len(v) for n, v in raw_objs.items() if len(v) > 1}
    res["raw_object_count"] = sum(len(v) for v in raw_objs.values())
    res["raw_unique_objects"] = len(raw_objs)
    res["raw_duplicate_definitions"] = {str(k): v for k, v in sorted(dup_defs.items())[:500]}
    res["raw_duplicate_count"] = len(dup_defs)
    not_in_xref = sorted(n for n in raw_objs if n not in all_entries)
    res["objects_in_file_not_in_xref"] = not_in_xref[:500]
    res["objects_not_in_xref_count"] = len(not_in_xref)
    sizes = [s["declared_size"] for s in res["xref_sections"] if s.get("declared_size")]
    res["declared_size"] = sizes[0] if sizes else None
    res["max_object_number"] = max(list(raw_objs) + list(compressed_in) or [0])
    res["objects_in_object_streams"] = len(compressed_in)
    res["_compressed_in"] = compressed_in

    length_issues, streams_checked = [], 0
    for objnum, defs in raw_objs.items():
        for gen, off in defs:
            body = raw_object_body(data, off, LIMIT["max_decoded_stream"])
            sm = re.search(rb"stream\r?\n", body)
            if not sm:
                continue
            streams_checked += 1
            header = body[:sm.start()]
            lm = re.search(rb"/Length\s+(\d+)(\s+(\d+)\s+R)?", header)
            if not lm:
                length_issues.append({"object": objnum, "issue": "no /Length"})
                continue
            if lm.group(2):
                ref = int(lm.group(1))
                if ref not in raw_objs:
                    length_issues.append({"object": objnum, "issue": f"/Length refers to missing object {ref}"})
                    continue
                roff = raw_objs[ref][-1][1]
                vm = re.match(rb"\s*\d+\s+\d+\s+obj\s*(\d+)", data[roff:roff + 60])
                if not vm:
                    continue
                declared = int(vm.group(1))
            else:
                declared = int(lm.group(1))
            start = off + sm.end()
            es = data.find(b"endstream", start)
            if es == -1:
                length_issues.append({"object": objnum, "issue": "no endstream"})
                continue
            actual = len(data[start:es].rstrip(b"\r\n"))
            if abs(actual - declared) > 2:
                length_issues.append({"object": objnum, "declared": declared, "actual": actual})
    res["streams_checked"] = streams_checked
    res["stream_length_issues"] = length_issues[:500]
    res["stream_length_issue_count"] = len(length_issues)

    obfuscated = []
    for n in re.findall(rb"/[A-Za-z0-9_.\-]*#[0-9A-Fa-f]{2}[A-Za-z0-9_.#\-]*", data):
        dec = decode_pdf_name(n)
        if dec != n:
            obfuscated.append({"raw": n.decode("latin-1"), "decoded": dec.decode("latin-1")})
    res["hex_escaped_names"] = obfuscated[:200]
    res["hex_escaped_name_count"] = len(obfuscated)

    def count_kw(buf):
        return {k: len(re.findall(re.escape(k.encode()) + rb"(?![A-Za-z])", buf)) for k in CFG["keywords"]}
    res["keyword_counts_raw"] = count_kw(data)
    res["keyword_counts_raw_deobfuscated"] = count_kw(decode_pdf_name(data))
    return res


# --------------------------------------------------------------------------------------
# STEP 3: parse every object with pikepdf
# --------------------------------------------------------------------------------------
def name_str(x):
    try:
        return str(x) if isinstance(x, pikepdf.Name) else None
    except Exception:
        return None


def decode_stream(obj):
    info = {"filters": [], "raw_length": None, "decoded_length": None, "decode_error": None,
            "truncated": False, "skipped": False}
    try:
        num = obj.objgen[0]
    except Exception:
        num = None
    try:
        raw = obj.read_raw_bytes()
    except Exception as e:
        info["decode_error"] = f"read_raw failed: {e}"
        return None, info
    info["raw_length"] = len(raw)
    f = obj.stream_dict.get("/Filter")
    filters = [str(x) for x in f] if isinstance(f, pikepdf.Array) else ([str(f)] if f is not None else [])
    info["filters"] = filters
    has_parms = obj.stream_dict.get("/DecodeParms") is not None
    image_filters = {"/DCTDecode", "/JPXDecode", "/JBIG2Decode", "/CCITTFaxDecode"}
    try:
        if not filters:
            out = raw
        elif set(filters) & image_filters:
            return raw, info  # image data: keep raw bytes
        elif all(x in ("/FlateDecode", "/Fl", "/ASCIIHexDecode", "/AHx", "/ASCII85Decode", "/A85")
                 for x in filters) and not has_parms:
            out = raw
            for flt in filters:
                if flt in ("/FlateDecode", "/Fl"):
                    out, trunc = safe_flate(out, num)
                    info["truncated"] |= trunc
                elif flt in ("/ASCIIHexDecode", "/AHx"):
                    hx = re.sub(rb"\s", b"", out).split(b">")[0]
                    out = binascii.unhexlify(hx + (b"0" if len(hx) % 2 else b""))
                else:
                    a = re.sub(rb"\s", b"", out)
                    a = a[2:] if a.startswith(b"<~") else a
                    out = base64.a85decode(a.split(b"~>")[0])
        elif len(raw) <= LIMIT["max_stream_decode_uncommon_filters"]:
            out = obj.read_bytes()
        else:
            info["skipped"] = True
            info["decode_error"] = "skipped: large stream with uncommon filters"
            limit_hit("max_stream_decode_uncommon_filters", LIMIT["max_stream_decode_uncommon_filters"],
                      f"stream {num} ({len(raw)} bytes, filters {filters}) not decoded")
            return None, info
        info["decoded_length"] = len(out)
        return out, info
    except Exception as e:
        info["decode_error"] = str(e)[:200]
        return None, info


def walk_value(value, path, edges, actions, names_seen, src, depth=0):
    if depth > 50:
        return
    if isinstance(value, pikepdf.Object) and value.is_indirect and depth > 0:
        edges.append({"from": src, "key": path or "/", "to": value.objgen[0]})
        return
    if isinstance(value, pikepdf.Name):
        names_seen.append(str(value))
        return
    if isinstance(value, (pikepdf.Dictionary, pikepdf.Stream)):
        d = value.stream_dict if isinstance(value, pikepdf.Stream) else value
        s = d.get("/S")
        if s is not None and name_str(s):
            actions.append({"object": src, "path": path or "/", "type": str(s), "dict": d})
        for k in d.keys():
            names_seen.append(k)
            try:
                walk_value(d.get(k), f"{path}{k}", edges, actions, names_seen, src, depth + 1)
            except Exception:
                pass
    elif isinstance(value, pikepdf.Array):
        for i, v in enumerate(value):
            walk_value(v, f"{path}[{i}]", edges, actions, names_seen, src, depth + 1)


def step3_parse(path: str, compressed_in: dict):
    result = {"opened": False, "error": None, "encrypted": False, "warnings": [], "objects": []}
    try:
        pdf = pikepdf.open(path)  # an empty user password is tried automatically
    except pikepdf.PasswordError:
        result["error"] = "encrypted with a non-empty password"
        result["encrypted"] = True
        return None, {"result": result}
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"[:300]
        return None, {"result": result}
    result["opened"] = True
    result["encrypted"] = bool(pdf.is_encrypted)
    try:
        result["warnings"] = [str(w)[:200] for w in pdf.get_warnings()][:50]
    except Exception:
        pass

    objects, edges, actions, all_names, decoded = {}, [], [], [], {}
    for obj in pdf.objects:
        try:
            if not obj.is_indirect:
                continue
            num, gen = obj.objgen
        except Exception:
            continue
        info = {"id": num, "gen": gen, "in_object_stream": compressed_in.get(num)}
        names, n_act, n_edge = [], len(actions), len(edges)
        if isinstance(obj, pikepdf.Stream):
            d = obj.stream_dict
            info["kind"] = "stream"
            data, sinfo = decode_stream(obj)
            info.update(sinfo)
            if data is not None:
                decoded[num] = data
                info["decoded_entropy"] = entropy(data[:1_000_000])
                info["decoded_magic"] = file_magic(data)
        elif isinstance(obj, pikepdf.Dictionary):
            d = obj
            info["kind"] = "dictionary"
        elif isinstance(obj, pikepdf.Array):
            d = None
            info["kind"] = "array"
            info["length"] = len(obj)
        else:
            d = None
            try:
                info["kind"] = type(obj).__name__.lower()
                info["value"] = clip(str(obj), 200, f"object {num} value")
            except Exception:
                info["kind"] = "other"
        if d is not None:
            info["keys"] = [str(k) for k in d.keys()]
            for key in ("/Type", "/Subtype", "/S"):
                v = d.get(key)
                if v is not None and name_str(v):
                    info[key[1:].lower()] = str(v)
        walk_value(obj, "", edges, actions, names, num)
        all_names.extend(names)
        info["references_to"] = sorted({e["to"] for e in edges[n_edge:]})
        info["actions"] = [a["type"] for a in actions[n_act:]]
        objects[num] = info

    result["objects"] = [objects[k] for k in sorted(objects)]
    result["names_seen"] = Counter(all_names)
    return pdf, {"result": result, "objects": objects, "edges": edges, "actions": actions, "decoded": decoded,
                 "path": path}


# --------------------------------------------------------------------------------------
# STEP 4: reference graph
# --------------------------------------------------------------------------------------
def step4_graph(pdf, parsed) -> dict:
    objects, edges, actions = parsed["objects"], parsed["edges"], parsed["actions"]
    dangerous = set(CFG["dangerous_actions"])
    max_depth = LIMIT["max_graph_depth"]
    out = {"graph_depth_limit_hit": False}
    adj = {}
    for e in edges:
        adj.setdefault(e["from"], []).append(e)

    starts = []
    for k in ("/Root", "/Info", "/Encrypt"):
        try:
            v = pdf.trailer.get(k)
            if v is not None and v.is_indirect:
                starts.append(v.objgen[0])
        except Exception:
            pass
    reachable, dq = set(starts), deque(starts)
    while dq:
        n = dq.popleft()
        for e in adj.get(n, []):
            if e["to"] not in reachable:
                reachable.add(e["to"])
                dq.append(e["to"])

    orphans = [n for n, o in objects.items() if n not in reachable and o.get("type") not in ("/XRef", "/ObjStm")]
    broken = [e for e in edges if e["to"] not in objects]
    out["edge_count"] = len(edges)
    out["edges"] = edges[:5000]
    if len(edges) > 5000:
        limit_hit("report_edges", 5000, f"{len(edges)} edges, only 5000 stored", kind="storage")
    out["reachable_objects"] = len(reachable)
    out["orphan_objects"] = sorted(orphans)
    out["broken_references"] = broken[:500]
    out["broken_reference_count"] = len(broken)

    danger = {}
    for a in actions:
        if a["type"] in dangerous:
            danger.setdefault(a["object"], set()).add(a["type"])
    for n, o in objects.items():
        if o.get("type") == "/EmbeddedFile":
            danger.setdefault(n, set()).add("/EmbeddedFile")

    def is_auto_path(p):
        return "/OpenAction" in p or "/AA" in p or ("/Names" in p and "/JavaScript" in p)

    auto_roots = [(e["from"], e["key"], e["to"]) for e in edges if is_auto_path(e["key"])]
    try:
        js_tree = pdf.Root.get("/Names", {}).get("/JavaScript")
        if js_tree is not None and js_tree.is_indirect:
            auto_roots.append((pdf.Root.objgen[0], "/Names/JavaScript", js_tree.objgen[0]))
    except Exception:
        pass
    click_roots = [(n, "annotation", n) for n, o in objects.items()
                   if o.get("type") == "/Annot" or o.get("subtype") in ("/Link", "/Widget", "/Screen", "/RichMedia")]
    skip_keys = ("/Parent", "/P", "/Prev", "/Last", "/First", "/Dest")

    def search(roots, label):
        chains = []
        for src, key, start in roots:
            seen = {start: [f"{src} --{key}--> {start}"]}
            dq2 = deque([start])
            while dq2:
                n = dq2.popleft()
                chain = seen[n]
                if n in danger:
                    chains.append({"trigger": label, "trigger_object": src, "trigger_key": key,
                                   "payload_object": n, "payload": sorted(danger[n]),
                                   "chain": chain, "hops": len(chain)})
                nxt = [e for e in adj.get(n, []) if e["key"].split("[")[0] not in skip_keys and e["to"] not in seen]
                if len(chain) >= max_depth:
                    if nxt and not out["graph_depth_limit_hit"]:
                        out["graph_depth_limit_hit"] = True
                        limit_hit("max_graph_depth", max_depth, f"chain from object {src} ({key}) cut off")
                    continue
                for e in nxt:
                    seen[e["to"]] = chain + [f"{n} --{e['key']}--> {e['to']}"]
                    dq2.append(e["to"])
        return chains

    auto_chains = search(auto_roots, "automatic")
    for a in actions:
        if is_auto_path(a["path"]) and a["type"] in dangerous:
            auto_chains.append({"trigger": "automatic", "trigger_object": a["object"], "trigger_key": a["path"],
                                "payload_object": a["object"], "payload": [a["type"]],
                                "chain": [f"{a['object']} (inline {a['path']})"], "hops": 0})
    click_chains = search(click_roots, "click")

    def dedup(chains):
        seen, res = set(), []
        for c in chains:
            k = (c["trigger_object"], c["trigger_key"], c["payload_object"])
            if k not in seen:
                seen.add(k)
                res.append(c)
        return res

    out["auto_trigger_chains"] = dedup(auto_chains)
    out["click_trigger_chains"] = dedup(click_chains)
    out["dangerous_objects"] = {str(k): sorted(v) for k, v in sorted(danger.items())}
    return out


# --------------------------------------------------------------------------------------
# JavaScript helpers: beautify (item 15) and SAFE static deobfuscation (item 16)
# Nothing is executed: the code is only rewritten as text.
# --------------------------------------------------------------------------------------
STR_LIT = r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\''


def js_unquote(lit: str) -> str:
    body = lit[1:-1]

    def rep(m):
        s = m.group(0)
        c = s[1]
        if c == "x":
            return chr(int(s[2:4], 16))
        if c == "u":
            return chr(int(s[2:6], 16))
        return {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}.get(c, c)
    return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)", rep, body, flags=re.S)


def js_quote(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def percent_decode(s: str) -> str:
    s = re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    return re.sub(r"%([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)


def deobfuscate_js(code: str):
    """Safe text rewriting. Returns (code, list of techniques that were undone)."""
    if len(code) > LIMIT["max_js_deobfuscate_size"]:
        limit_hit("max_js_deobfuscate_size", LIMIT["max_js_deobfuscate_size"], f"{len(code)} chars not deobfuscated")
        return code, []
    techniques = Counter()
    num = r"(?:0x[0-9a-fA-F]+|\d+)"
    rules = [
        ("string_escapes", re.compile(STR_LIT),
         lambda m: js_quote(js_unquote(m.group(0))) if re.search(r"\\[xu0-7]", m.group(0)) else m.group(0)),
        ("unescape", re.compile(r"\bunescape\s*\(\s*(" + STR_LIT + r")\s*\)"),
         lambda m: js_quote(percent_decode(js_unquote(m.group(1))))),
        ("fromCharCode", re.compile(r"String\s*\.\s*fromCharCode\s*\(\s*(" + num + r"(?:\s*,\s*" + num + r")*)\s*\)"),
         lambda m: js_quote("".join(chr(int(x, 0) % 0x110000) for x in re.split(r"\s*,\s*", m.group(1).strip())))),
        ("string_concat", re.compile(r"(" + STR_LIT + r")\s*\+\s*(" + STR_LIT + r")"),
         lambda m: js_quote(js_unquote(m.group(1)) + js_unquote(m.group(2)))),
        ("bracket_access", re.compile(r"\[\s*(\"[A-Za-z_$][\w$]*\"|'[A-Za-z_$][\w$]*')\s*\]"),
         lambda m: "." + m.group(1)[1:-1]),
    ]
    passes = 0
    for passes in range(1, LIMIT["max_deobfuscation_passes"] + 1):
        before = code
        for name, rx, fn in rules:
            for _ in range(1000):
                new, n = rx.subn(fn, code)
                if new == code:
                    break
                techniques[name] += n
                code = new
        if code == before:
            break
    else:
        limit_hit("max_deobfuscation_passes", LIMIT["max_deobfuscation_passes"], "code still changing")
    return clean_text(code), sorted(techniques)


def beautify_js(code: str) -> str:
    if jsbeautifier is not None:
        try:
            return jsbeautifier.beautify(code)
        except Exception:
            pass
    # small fallback: newline + indent after ; { } outside of strings
    out, indent, i, q = [], 0, 0, None
    while i < len(code):
        c = code[i]
        if q:
            out.append(c)
            if c == "\\" and i + 1 < len(code):
                out.append(code[i + 1])
                i += 1
            elif c == q:
                q = None
        elif c in "\"'":
            q = c
            out.append(c)
        elif c == "{":
            indent += 1
            out.append("{\n" + "    " * indent)
        elif c == "}":
            indent = max(indent - 1, 0)
            out.append("\n" + "    " * indent + "}\n" + "    " * indent)
        elif c == ";":
            out.append(";\n" + "    " * indent)
        elif c == "\n":
            pass
        else:
            out.append(c)
        i += 1
    return re.sub(r"\n\s*\n", "\n", "".join(out)).strip()


def js_entry(code: str, source: str, obj, path: str) -> dict:
    code = clean_text(code or "")
    deob, techniques = deobfuscate_js(code)
    n = max(len(code), 1)
    sus = {k: len(re.findall(p, code)) for k, p in CFG["js_suspicious"].items()}
    sus_deob = {k: len(re.findall(p, deob)) for k, p in CFG["js_suspicious"].items()}
    reads = {k: len(re.findall(p, deob)) for k, p in CFG["js_reads_document"].items()}
    literals = [js_unquote(m) for m in re.findall(STR_LIT, code)]
    escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|%u[0-9a-fA-F]{4}|%[0-9a-fA-F]{2}", code))
    return {
        "object": obj, "source": source, "path": path, "length": len(code),
        "entropy": entropy(code.encode("utf-8", "replace")),
        "nonprintable_ratio": round(sum(1 for c in code if not c.isprintable() and c not in "\r\n\t") / n, 4),
        "concat_count": len(re.findall(r"[\"']\s*\+\s*[\"']", code)),
        "escape_ratio": round(escapes * 4 / n, 4),
        "longest_string_literal": max((len(s) for s in literals), default=0),
        "suspicious_functions": {k: v for k, v in sus.items() if v},
        "suspicious_after_deobfuscation": {k: v for k, v in sus_deob.items() if v},
        "revealed_by_deobfuscation": sorted(k for k in sus_deob if sus_deob[k] > sus[k]),
        "reads_document_data": {k: v for k, v in reads.items() if v},
        # heap-spray heuristic from pdf_extractor.py v1: many unescape() calls building a long script
        "unescape_count": code.count("unescape("),
        "heap_spray_suspected": code.count("unescape(") > CFG["heuristics"]["heap_spray_min_unescape"]
                                and len(code) > CFG["heuristics"]["heap_spray_min_length"],
        "deobfuscation_techniques": techniques,
        "deobfuscation_changed_code": deob != code,
        "urls": sorted(set(re.findall(r"https?://[^\s'\"()<>\\]+", deob)))[:100],
        "code": clip(code, what=f"JS code (object {obj})"),
        "code_beautified": clip(beautify_js(code), what=f"beautified JS (object {obj})"),
        "code_deobfuscated": clip(beautify_js(deob), what=f"deobfuscated JS (object {obj})") if deob != code else None,
    }


# --------------------------------------------------------------------------------------
# STEP 5: content extraction
# --------------------------------------------------------------------------------------
def analyze_url(url: str) -> dict:
    u = url.strip()
    try:
        p = urlparse(u)
    except Exception:
        return {"url": u, "parse_error": True}
    host = (p.hostname or "").lower()
    rest = (p.path + "?" + p.query + "#" + p.fragment).lower()
    free = any(host == d or host.endswith("." + d) for d in CFG["free_hosting"])
    parents = [".".join(host.split(".")[i:]) for i in range(max(len(host.split(".")) - 1, 0))]
    # a subdomain of a free hosting site is NOT trusted even if the hosting site is a top site
    in_top = (not free) and any(h in TOP_SITES for h in parents)
    in_feed = u.lower().rstrip("/") in PHISH_FEED or host in PHISH_FEED
    return {
        "url": clip(u, 500, "URL"),
        "scheme": p.scheme,
        "host": host,
        "is_ip": bool(re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host)) if host else False,
        "free_hosting": free,
        "shortener": any(host == d or host.endswith("." + d) for d in CFG["url_shorteners"]),
        "punycode": "xn--" in host,
        "has_at_sign": "@" in (p.netloc or ""),
        "subdomain_count": max(host.count(".") - 1, 0),
        "brand_in_host": [b for b in CFG["brands"] if b in host],
        "brand_outside_host": [b for b in CFG["brands"] if b in rest and b not in host],
        "domain_like_text_in_query_or_fragment": bool(re.search(r"[a-z0-9-]+\.(com|net|org|co|io)\b",
                                                                (p.query + "#" + p.fragment).lower())),
        "file_ext_in_path_or_fragment": bool(re.search(r"\.(pdf|doc|docx|xls|xlsx|zip|exe|html?)\b", rest)),
        # list-free features (item 10)
        "length": len(u),
        "entropy": entropy(u.encode("utf-8", "replace")),
        "host_entropy": entropy(host.encode()),
        "digit_ratio": round(sum(c.isdigit() for c in u) / max(len(u), 1), 3),
        "hyphen_count": host.count("-"),
        "query_fragment_length": len(p.query) + len(p.fragment),
        "path_segments": len([s for s in p.path.split("/") if s]),
        "percent_encoded": len(re.findall(r"%[0-9a-fA-F]{2}", u)),
        # optional external lists (item 9)
        "in_top_sites": in_top,
        "in_phish_feed": in_feed,
        "suspicious_tld": any(host.endswith(t) for t in CFG.get("suspicious_tlds", [])),
    }


def extract_page_text(page, page_index):
    res = {"page": page_index + 1, "text": "", "chars": 0, "invisible_chars": 0, "tiny_font_chars": 0,
           "white_text_chars": 0, "offpage_chars": 0, "error": None}
    try:
        mb = [float(x) for x in page.mediabox]
        x0, y0, x1, y1 = min(mb[0], mb[2]), min(mb[1], mb[3]), max(mb[0], mb[2]), max(mb[1], mb[3])
    except Exception:
        x0, y0, x1, y1 = 0, 0, 612, 792
    parts, tr, size, white = [], 0, 12.0, False
    tx = ty = lx = ly = 0.0
    scale = 1.0
    try:
        ops = pikepdf.parse_content_stream(page)
    except Exception as e:
        res["error"] = str(e)[:200]
        return res
    for operands, op in ops:
        op = str(op)
        try:
            if op == "BT":
                tx = ty = lx = ly = 0.0
            elif op == "Tr":
                tr = int(operands[0])
            elif op == "Tf":
                size = float(operands[1])
            elif op == "Tm":
                a, b, c, d, e, f = [float(x) for x in operands]
                scale = math.hypot(a, b) or 1.0
                tx = lx = e
                ty = ly = f
            elif op in ("Td", "TD"):
                lx += float(operands[0]) * scale
                ly += float(operands[1]) * scale
                tx, ty = lx, ly
            elif op in ("rg", "g", "k"):
                vals = [float(x) for x in operands]
                white = (op == "rg" and all(v >= 0.95 for v in vals)) or \
                        (op == "g" and vals[0] >= 0.95) or (op == "k" and all(v <= 0.05 for v in vals))
            elif op in ("Tj", "'", '"', "TJ"):
                if op == "TJ":
                    s = "".join(pdf_string_to_text(x) for x in operands[0] if isinstance(x, pikepdf.String))
                else:
                    s = pdf_string_to_text(operands[-1])
                n = len(s.strip())
                parts.append(s)
                res["chars"] += n
                if tr in (3, 7):
                    res["invisible_chars"] += n
                if abs(size * scale) < 1.0:
                    res["tiny_font_chars"] += n
                if white:
                    res["white_text_chars"] += n
                if not (x0 - 5 <= tx <= x1 + 5 and y0 - 5 <= ty <= y1 + 5):
                    res["offpage_chars"] += n
                if op in ("'", '"'):
                    ly -= size
            elif op == "T*":
                ly -= size
        except Exception:
            continue
    res["text"] = " ".join(parts)
    return res


def extract_xfa(pdf, decoded) -> dict:
    """Item 17: scripts inside XFA forms (<script> in the XFA XML)."""
    res = {"present": False, "xml_length": 0, "scripts": [], "events": [], "auto_events": 0}
    try:
        acro = pdf.Root.get("/AcroForm")
        xfa = acro.get("/XFA") if acro is not None else None
    except Exception:
        xfa = None
    if xfa is None:
        return res
    res["present"] = True
    streams = [xfa] if isinstance(xfa, pikepdf.Stream) else \
        [x for x in xfa if isinstance(x, pikepdf.Stream)] if isinstance(xfa, pikepdf.Array) else []
    xml = b""
    for s in streams:
        b = decoded.get(s.objgen[0])
        if b is None:
            b, _ = decode_stream(s)
        xml += b or b""
    text = xml.decode("utf-8", "replace")
    res["xml_length"] = len(text)
    for attrs, body in re.findall(r"<script\b([^>]*)>(.*?)</script\s*>", text, re.S | re.I):
        res["scripts"].append({"attributes": attrs.strip()[:200], "code": body})
    res["events"] = sorted(Counter(re.findall(r"<event\b[^>]*activity\s*=\s*[\"'](\w+)", text, re.I)).items())
    res["auto_events"] = sum(c for e, c in res["events"] if e.lower() in ("initialize", "docready", "ready", "preopen"))
    return res


def collect_document_data(pdf, content) -> list:
    """Item 18: places a script can read hidden code from (metadata, form values, annotation text)."""
    code_rx = re.compile(CFG["code_like_data"], re.I)
    items = []

    def add(source, name, value):
        if value is None:
            return
        v = clean_text(pdf_string_to_text(value) if isinstance(value, (pikepdf.String, bytes)) else str(value))
        if not v.strip():
            return
        items.append({"source": source, "name": name, "length": len(v), "code_like": bool(code_rx.search(v)),
                      "value": clip(v, 1000, f"{source} {name}")})

    try:
        info = pdf.trailer.get("/Info")
        if info is not None:
            for k in info.keys():
                add("info", str(k), info.get(k))
    except Exception:
        pass
    try:
        acro = pdf.Root.get("/AcroForm")
        stack = list(acro.get("/Fields", [])) if acro is not None else []
        seen = 0
        while stack and seen < 5000:
            f = stack.pop()
            seen += 1
            try:
                name = pdf_string_to_text(f.get("/T")) if f.get("/T") is not None else "?"
                for key in ("/V", "/DV", "/TU"):
                    if isinstance(f.get(key), pikepdf.String):
                        add("form_field", f"{name}{key}", f.get(key))
                stack.extend(list(f.get("/Kids", [])))
            except Exception:
                continue
    except Exception:
        pass
    for i, page in enumerate(pdf.pages):
        try:
            for an in page.get("/Annots", []):
                for key in ("/Contents", "/Subj", "/T", "/RC"):
                    v = an.get(key)
                    if isinstance(v, pikepdf.String):
                        add("annotation", f"page{i + 1}{key}", v)
        except Exception:
            continue
    return items


RARE_IMAGE_FILTERS = {"/JBIG2Decode", "/JPXDecode", "/CCITTFaxDecode"}
# Signatures of other file types hidden inside image data (strict forms to avoid random matches)
EMBEDDED_SIGNATURES = {
    "windows_executable": re.compile(rb"This program cannot be run in DOS mode"),
    "zip_or_office": re.compile(rb"PK\x03\x04[\x0a\x14\x2d]\x00"),
    "pdf": re.compile(rb"%PDF-[12]\.\d"),
    "elf_executable": re.compile(rb"\x7fELF[\x01\x02][\x01\x02]\x01"),
    "ole_office": re.compile(rb"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    "script": re.compile(rb"<script|powershell|#!/bin/", re.I),
}
COLOR_COMPONENTS = {"/DeviceGray": 1, "/CalGray": 1, "/G": 1, "/DeviceRGB": 3, "/CalRGB": 3, "/RGB": 3,
                    "/Lab": 3, "/DeviceCMYK": 4, "/CMYK": 4, "/Indexed": 1, "/I": 1}


def check_image(d, filters, raw: bytes, decoded):
    """Static checks on one image stream. Never renders or decodes pixels for display."""
    res = {"rare_filters": sorted(set(filters) & RARE_IMAGE_FILTERS), "trailing_bytes": 0,
           "embedded_signatures": [], "dimension_mismatch": False, "header_invalid": False, "notes": []}
    last = filters[-1] if filters else None

    # 1. data after the image's end marker (JPEG ends with FF D9, PNG with IEND)
    if last in ("/DCTDecode", "/DCT"):
        if not raw.startswith(b"\xff\xd8"):
            res["header_invalid"] = True
            res["notes"].append("JPEG data does not start with FF D8")
        eoi = raw.rfind(b"\xff\xd9")
        if eoi != -1:
            tail = raw[eoi + 2:].rstrip(b"\x00\r\n\t ")
            res["trailing_bytes"] = len(tail)
        else:
            res["notes"].append("JPEG end marker FF D9 not found")
    elif last in ("/JPXDecode",):
        if not (raw.startswith(b"\x00\x00\x00\x0cjP  ") or raw.startswith(b"\xff\x4f\xff\x51")):
            res["header_invalid"] = True
            res["notes"].append("JPEG 2000 data has no valid signature")
    for blob in (raw, decoded):
        if blob and blob.startswith(b"\x89PNG\r\n\x1a\n"):
            iend = blob.rfind(b"IEND")
            if iend != -1:
                res["trailing_bytes"] = max(res["trailing_bytes"], len(blob[iend + 8:].rstrip(b"\x00\r\n\t ")))

    # 2. other file types hidden inside the image data
    found = set()
    for blob in (raw, decoded):
        if blob:
            for name, rx in EMBEDDED_SIGNATURES.items():
                if rx.search(blob[:LIMIT["max_decoded_stream"]]):
                    found.add(name)
    res["embedded_signatures"] = sorted(found)

    # 3. declared size vs actual data (only for uncompressed / Flate pixel data we decoded)
    try:
        w, h = int(d.get("/Width", 0)), int(d.get("/Height", 0))
        if d.get("/ImageMask") is True:
            comps, bpc = 1, 1
        else:
            cs = d.get("/ColorSpace")
            if isinstance(cs, pikepdf.Array) and len(cs) > 0:
                base = str(cs[0])
                comps = int(cs[1].stream_dict.get("/N", 0)) if base == "/ICCBased" else COLOR_COMPONENTS.get(base)
            else:
                comps = COLOR_COMPONENTS.get(str(cs)) if cs is not None else None
            bpc = int(d.get("/BitsPerComponent", 8))
        if w > 0 and h > 0 and comps and decoded is not None and not (set(filters) & (RARE_IMAGE_FILTERS | {"/DCTDecode", "/DCT"})):
            expected = ((w * comps * bpc + 7) // 8) * h
            if len(decoded) < expected or len(decoded) > expected * 1.1 + 1024:
                res["dimension_mismatch"] = True
                res["notes"].append(f"declared {w}x{h}x{comps}@{bpc}bit = {expected} bytes, data has {len(decoded)}")
        if w > 0 and h > 0 and (w * h > 400_000_000):
            res["dimension_mismatch"] = True
            res["notes"].append(f"implausible image size {w}x{h}")
    except Exception:
        pass
    return res


def scan_qr_codes(path: str) -> dict:
    """Render the first pages and decode QR codes on them (static: an image is decoded, nothing runs).
    Phishing PDFs increasingly put the link in a QR code so that no /URI action exists."""
    res = {"scanned": False, "pages_scanned": 0, "codes": [], "error": None}
    if pymupdf is None or cv2 is None:
        res["error"] = "needs PyMuPDF and OpenCV (pip install pymupdf opencv-python-headless)"
        return res
    max_pages = LIMIT.get("qr_max_pages", 3)
    max_px = LIMIT.get("qr_max_pixels", 2500)
    try:
        detector = cv2.QRCodeDetector()
        with pymupdf.open(path) as doc:
            for i, page in enumerate(doc):
                if i >= max_pages:
                    break
                r = page.rect
                longest = max(float(r.width), float(r.height), 1.0)
                zoom = min(150 / 72, max_px / longest)          # about 150 dpi, capped in pixels
                pix = page.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom), colorspace=pymupdf.csGRAY, alpha=False)
                img = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width)
                texts = []
                try:
                    ok, decoded, _pts, _ = detector.detectAndDecodeMulti(img)
                    texts = [t for t in decoded if t] if ok else []
                except cv2.error:
                    texts = []
                if not texts:
                    try:
                        t, _pts, _ = detector.detectAndDecode(img)
                        texts = [t] if t else []
                    except cv2.error:
                        texts = []
                for t in texts:
                    t = clean_text(t)
                    is_url = bool(re.match(r"(?i)(https?://|www\.)", t.strip()))
                    res["codes"].append({"page": i + 1, "is_url": is_url, "content": clip(t, 500, "QR code content")})
                res["pages_scanned"] += 1
        res["scanned"] = True
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {e}"[:200]
    return res


def step5_content(pdf, parsed) -> dict:
    objects, actions, decoded, edges = parsed["objects"], parsed["actions"], parsed["decoded"], parsed["edges"]
    dangerous, known = set(CFG["dangerous_actions"]), set(CFG["known_actions"])
    out = {"javascript": [], "urls": [], "launch_actions": [], "embedded_files": [], "other_actions": [],
           "unknown_actions": [], "pages": [], "metadata": {}, "forms": {}, "xfa": {}, "document_data": []}

    incoming = {}
    for e in edges:
        incoming.setdefault(e["to"], []).append(e["key"])
    action_ctx = re.compile(r"(/A|/OpenAction|/AA/\w+|/Next(\[\d+\])?|/Names\[\d+\])$")

    def is_action(a):
        d = a["dict"]
        if d.get("/Type") == "/Action" or action_ctx.search(a["path"]):
            return True
        return a["path"] == "/" and any(action_ctx.search(k) for k in incoming.get(a["object"], []))

    for a in actions:
        d, t = a["dict"], a["type"]
        via_next = "/Next" in a["path"] or any("/Next" in k for k in incoming.get(a["object"], []))
        if is_action(a) and t not in known:
            out["unknown_actions"].append({"object": a["object"], "path": a["path"], "type": t})
        if t == "/JavaScript":
            js = d.get("/JS")
            code = ""
            if isinstance(js, pikepdf.Stream):
                b = decoded.get(js.objgen[0])
                if b is None:
                    b, _ = decode_stream(js)
                code = b.decode("latin-1", errors="replace") if b is not None else ""
            elif js is not None:
                code = pdf_string_to_text(js)
            entry = js_entry(code, "JavaScript action", a["object"], a["path"])
            entry["via_next_chain"] = via_next
            out["javascript"].append(entry)
        elif t == "/URI":
            uri = d.get("/URI")
            if uri is not None:
                out["urls"].append({"object": a["object"], "source": "URI action", **analyze_url(pdf_string_to_text(uri))})
        elif t == "/Launch":
            entry = {"object": a["object"], "path": a["path"]}
            for k in ("/F", "/Win", "/Mac", "/Unix", "/NewWindow"):
                v = d.get(k)
                if v is not None:
                    entry[k[1:]] = clip(pdf_string_to_text(v) if isinstance(v, pikepdf.String) else str(v), 500, "launch target")
            out["launch_actions"].append(entry)
        elif t in dangerous:
            f, target = d.get("/F"), None
            try:
                if isinstance(f, pikepdf.String):
                    target = pdf_string_to_text(f)
                elif isinstance(f, pikepdf.Dictionary) and f.get("/F") is not None:
                    target = pdf_string_to_text(f.get("/F"))
                elif f is not None:
                    target = str(f)
            except Exception:
                target = None
            out["other_actions"].append({"object": a["object"], "path": a["path"], "type": t,
                                         "target": clip(target, 500, "action target")})
            if target and re.match(r"https?://", target):
                out["urls"].append({"object": a["object"], "source": f"{t} target", **analyze_url(target)})

    # XFA scripts (item 17)
    xfa = extract_xfa(pdf, decoded)
    for i, s in enumerate(xfa["scripts"]):
        e = js_entry(s["code"], "XFA script", None, f"XFA script #{i + 1} {s['attributes']}")
        e["via_next_chain"] = False
        out["javascript"].append(e)
    out["xfa"] = {k: v for k, v in xfa.items() if k != "scripts"}
    out["xfa"]["script_count"] = len(xfa["scripts"])

    for js in out["javascript"]:
        for u in js["urls"]:
            out["urls"].append({"object": js["object"], "source": f"inside {js['source']}", **analyze_url(u)})

    # embedded files
    names_by_stream = {}
    for n, o in objects.items():
        if o.get("type") == "/Filespec":
            try:
                fs = pdf.get_object((n, o["gen"]))
                fname = fs.get("/UF") or fs.get("/F")
                ef = fs.get("/EF")
                if ef is not None:
                    for k in ef.keys():
                        s = ef.get(k)
                        if s is not None and s.is_indirect:
                            names_by_stream[s.objgen[0]] = pdf_string_to_text(fname) if fname is not None else None
            except Exception:
                pass
    for n, o in objects.items():
        if o.get("type") == "/EmbeddedFile":
            b = decoded.get(n) or b""
            fname = names_by_stream.get(n)
            ext = os.path.splitext(fname or "")[1].lower()
            out["embedded_files"].append({
                "object": n, "filename": fname, "extension": ext,
                "dangerous_extension": ext in CFG["dangerous_extensions"],
                "size": len(b), "magic": file_magic(b), "sha256": hashlib.sha256(b).hexdigest() if b else None,
                "entropy": entropy(b[:1_000_000]), "decode_incomplete": bool(o.get("truncated") or o.get("skipped")),
            })

    # page text via PyMuPDF when available (more accurate with custom font encodings).
    # The analyzer's own content-stream walk is still used for hidden-text detection.
    mu_text = {}
    out["text_source"] = "analyzer"
    if pymupdf is not None:
        try:
            with pymupdf.open(parsed["path"]) as doc:
                for i, p in enumerate(doc):
                    mu_text[i] = p.get_text()
            out["text_source"] = "pymupdf"
        except Exception as e:
            out["text_source"] = f"analyzer (pymupdf failed: {str(e)[:100]})"
            mu_text = {}

    # pages
    for i, page in enumerate(pdf.pages):
        pt = extract_page_text(page, i)
        if i in mu_text:
            pt["text"] = mu_text[i]
        try:
            mb = [float(x) for x in page.mediabox]
            page_area = abs(mb[2] - mb[0]) * abs(mb[3] - mb[1]) or 1
        except Exception:
            page_area = 612 * 792
        n_annots, max_cov, n_links = 0, 0.0, 0
        try:
            for an in page.get("/Annots", []):
                n_annots += 1
                if an.get("/Subtype") == "/Link" or an.get("/A") is not None:
                    n_links += 1
                    r = [float(x) for x in an.get("/Rect", [0, 0, 0, 0])]
                    max_cov = max(max_cov, min(abs(r[2] - r[0]) * abs(r[3] - r[1]) / page_area, 1.0))
        except Exception:
            pass
        text = pt["text"]
        hits = {k: len(re.findall(p, text, re.I)) for k, p in CFG["text_patterns"].items()}
        pt["pattern_hits"] = {k: v for k, v in hits.items() if v}
        pt.update({"annotations": n_annots, "links": n_links, "max_link_coverage": round(max_cov, 3), "images": 0})
        try:
            xo = page.get("/Resources", {}).get("/XObject", {})
            pt["images"] = sum(1 for k in xo.keys() if xo[k].get("/Subtype") == "/Image")
        except Exception:
            pass
        pt["text"] = clip(clean_text(text), what=f"page {i + 1} text")
        out["pages"].append(pt)

    try:
        info = pdf.trailer.get("/Info")
        if info is not None:
            for k in ("/Title", "/Author", "/Creator", "/Producer", "/CreationDate", "/ModDate"):
                v = info.get(k)
                if v is not None:
                    out["metadata"][k[1:]] = clip(clean_text(pdf_string_to_text(v)), 300, f"metadata {k}")
    except Exception:
        pass
    try:
        acro = pdf.Root.get("/AcroForm")
        out["forms"] = {"has_acroform": acro is not None, "has_xfa": xfa["present"],
                        "field_count": len(acro.get("/Fields", [])) if acro is not None else 0}
    except Exception:
        out["forms"] = {"has_acroform": False, "has_xfa": False, "field_count": 0}

    out["document_data"] = collect_document_data(pdf, out)

    # images (from pdf_extractor.py v1): entropy and size-vs-dimensions, without saving the images
    # plus image-attack / hidden-data checks (trailing data, embedded files, rare decoders,
    # size mismatches, invalid headers, unused images). Pixel-level steganography is NOT checked.
    hi = CFG["heuristics"]["high_entropy_image"]
    used_keys = ("/XObject", "/SMask", "/Mask", "/Thumb", "/Alternates", "/Image", "/Pattern")
    used_images = {e["to"] for e in edges if any(k in e["key"] for k in used_keys)}
    images = []
    for n, o in objects.items():
        if o.get("kind") != "stream" or o.get("subtype") != "/Image":
            continue
        try:
            s = pdf.get_object((n, o["gen"]))
            d = s.stream_dict
            w, h = int(d.get("/Width", 0)), int(d.get("/Height", 0))
            raw = s.read_raw_bytes()
            ent = entropy(raw[:2_000_000])
            expected = w * h * 3
            filters = o.get("filters", [])
            info = {"object": n, "width": w, "height": h, "filters": filters,
                    "raw_size": len(raw), "entropy": ent, "high_entropy": ent > hi,
                    "size_ratio_vs_raw_rgb": round(len(raw) / expected, 4) if expected else None}
            info.update(check_image(d, filters, raw, decoded.get(n)))
            info["unused"] = n not in used_images
            images.append(info)
        except Exception:
            continue
    out["images"] = images[:500]
    out["image_summary"] = {
        "count": len(images), "high_entropy": sum(1 for i in images if i["high_entropy"]),
        "max_entropy": max((i["entropy"] for i in images), default=0),
        "max_size_ratio": max((i["size_ratio_vs_raw_rgb"] or 0 for i in images), default=0),
        "trailing_data": sum(1 for i in images if i["trailing_bytes"] > 0),
        "max_trailing_bytes": max((i["trailing_bytes"] for i in images), default=0),
        "embedded_magic": sum(1 for i in images if i["embedded_signatures"]),
        "rare_filter": sum(1 for i in images if i["rare_filters"]),
        "jbig2": sum(1 for i in images if "/JBIG2Decode" in i["rare_filters"]),
        "dimension_mismatch": sum(1 for i in images if i["dimension_mismatch"]),
        "header_invalid": sum(1 for i in images if i["header_invalid"]),
        "unused": sum(1 for i in images if i["unused"]),
    }

    # form exfiltration (from pdf_extractor.py v1): a form that submits data to an external address
    # QR codes: decode them and analyze the URLs like any other link
    qr = scan_qr_codes(parsed["path"])
    for code in qr["codes"]:
        if code["is_url"]:
            u = code["content"].strip()
            u = u if re.match(r"(?i)https?://", u) else "http://" + u
            code["url_analysis"] = analyze_url(u)
            out["urls"].append({"object": None, "source": f"QR code (page {code['page']})", **code["url_analysis"]})
    out["qr"] = qr

    out["submitform_external"] = sum(1 for a in out["other_actions"]
                                     if a["type"] == "/SubmitForm" and a["target"]
                                     and re.match(r"(https?|ftp|mailto):", a["target"], re.I))
    return out


# --------------------------------------------------------------------------------------
# Feature vector for ML  (works with partial results: missing steps give 0s)
# --------------------------------------------------------------------------------------
def build_features(raw, struct, parse_res, graph, content, status) -> dict:
    raw, struct, parse_res, graph, c = raw or {}, struct or {}, parse_res or {}, graph or {}, content or {}
    f = {}
    # ---- analysis status (items 1-7) ----
    f["analysis_complete"] = int(status["complete"])
    f["analysis_timeout"] = int(status["timeout"])
    f["analyzer_crashed"] = int(status["crashed"])
    f["file_too_large"] = int(status["file_too_large"])
    f["steps_completed"] = len(status["steps_completed"])
    for s in ("step2", "step3", "step4", "step5"):
        f[f"{s}_failed"] = int(s in status["steps_failed"] or (s not in status["steps_completed"]))
    f["limits_hit"] = sum(1 for l in status["limits_hit"] if l["kind"] == "analysis")
    f["graph_depth_limit_hit"] = int(bool(graph.get("graph_depth_limit_hit")))
    f["xref_section_limit_hit"] = int(bool(struct.get("xref_section_limit_hit")))
    # ---- step 1 ----
    f["file_size"] = raw.get("file_size", 0)
    f["header_offset"] = max(raw.get("header_offset", 0), 0)
    f["no_header"] = int(bool(raw) and not raw.get("header_found"))
    f["eof_count"] = raw.get("eof_count", 0)
    f["bytes_after_last_eof"] = raw.get("bytes_after_last_eof", 0)
    f["file_entropy"] = raw.get("file_entropy", 0)
    # ---- step 2 ----
    secs = struct.get("xref_sections", [])
    f["xref_sections"] = len(secs)
    f["xref_streams"] = sum(1 for s in secs if s["type"] == "stream")
    f["invalid_xref_sections"] = sum(1 for s in secs if not s["valid_offset"])
    f["no_startxref"] = int(bool(struct) and not struct.get("startxref_values"))
    f["offset_mismatches"] = struct.get("offset_mismatch_count", 0)
    f["objects_redefined"] = struct.get("objects_redefined_count", 0)
    f["raw_duplicate_objects"] = struct.get("raw_duplicate_count", 0)
    f["objects_not_in_xref"] = struct.get("objects_not_in_xref_count", 0)
    ds = struct.get("declared_size")
    f["size_mismatch"] = int(ds is not None and ds != struct.get("max_object_number", 0) + 1)
    f["stream_length_issues"] = struct.get("stream_length_issue_count", 0)
    f["hex_escaped_names"] = struct.get("hex_escaped_name_count", 0)
    f["objects_in_objstm"] = struct.get("objects_in_object_streams", 0)
    f["structure_errors"] = len(struct.get("errors", []))
    added = struct.get("objects_added_by_updates", {}).values()
    f["update_added_trigger"] = int(any(set(v) & {"/OpenAction", "/AA"} for v in added))
    f["update_added_payload"] = int(any(set(v) & {"/JS", "/JavaScript", "/Launch", "/EmbeddedFile", "/URI"} for v in added))
    kw_raw = struct.get("keyword_counts_raw", {})
    for k in CFG["keywords"]:
        f["raw_kw_" + k[1:].lower()] = kw_raw.get(k, 0)
    # ---- step 3 ----
    f["parse_failed"] = int(bool(parse_res) and not parse_res.get("opened"))
    f["encrypted"] = int(bool(parse_res.get("encrypted")))
    f["parser_warnings"] = len(parse_res.get("warnings", []))
    objs = parse_res.get("objects", [])
    streams = [o for o in objs if o.get("kind") == "stream"]
    f["num_objects"] = len(objs)
    f["num_streams"] = len(streams)
    f["stream_decode_errors"] = sum(1 for o in streams if o.get("decode_error") and not o.get("skipped"))
    f["streams_truncated"] = sum(1 for o in streams if o.get("truncated"))
    f["streams_skipped"] = sum(1 for o in streams if o.get("skipped"))
    f["max_filter_chain"] = max((len(o.get("filters", [])) for o in streams), default=0)
    f["max_stream_entropy"] = max((o.get("decoded_entropy", 0) for o in streams), default=0)
    names = parse_res.get("names_seen", Counter())
    for k in CFG["keywords"]:
        f["parsed_kw_" + k[1:].lower()] = names.get(k, 0)
    f["hidden_keywords"] = sum(max(names.get(k, 0) - kw_raw.get(k, 0), 0)
                               for k in ("/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/URI"))
    # ---- step 4 ----
    auto, click = graph.get("auto_trigger_chains", []), graph.get("click_trigger_chains", [])
    pl = lambda chains, p: int(any(p in ch["payload"] for ch in chains))
    f["edges"] = graph.get("edge_count", 0)
    f["orphan_objects"] = len(graph.get("orphan_objects", []))
    f["broken_references"] = graph.get("broken_reference_count", 0)
    f["auto_to_javascript"] = pl(auto, "/JavaScript")
    f["auto_to_launch"] = pl(auto, "/Launch")
    f["auto_to_uri"] = pl(auto, "/URI")
    f["auto_to_embedded"] = pl(auto, "/EmbeddedFile")
    f["auto_to_submitform"] = pl(auto, "/SubmitForm")
    f["auto_to_remote_goto"] = int(pl(auto, "/GoToR") or pl(auto, "/GoToE"))
    f["click_to_uri"] = pl(click, "/URI")
    f["click_to_javascript"] = pl(click, "/JavaScript")
    f["max_chain_hops"] = max((ch["hops"] for ch in auto + click), default=0)
    # ---- step 5: JavaScript ----
    js = c.get("javascript", [])
    f["js_count"] = len(js)
    f["js_total_length"] = sum(j["length"] for j in js)
    f["js_max_entropy"] = max((j["entropy"] for j in js), default=0)
    f["js_longest_string"] = max((j["longest_string_literal"] for j in js), default=0)
    f["js_max_nonprintable_ratio"] = max((j["nonprintable_ratio"] for j in js), default=0)
    f["js_concat_count"] = sum(j["concat_count"] for j in js)
    f["js_max_escape_ratio"] = max((j["escape_ratio"] for j in js), default=0)
    f["js_deobfuscation_changed"] = sum(1 for j in js if j["deobfuscation_changed_code"])
    f["js_revealed_by_deobfuscation"] = sum(len(j["revealed_by_deobfuscation"]) for j in js)
    f["js_via_next_chain"] = sum(1 for j in js if j.get("via_next_chain"))
    f["js_from_xfa"] = sum(1 for j in js if j["source"] == "XFA script")
    for k in CFG["js_suspicious"]:
        f["js_" + k] = sum(j["suspicious_after_deobfuscation"].get(k, 0) for j in js)
    f["js_reads_document"] = sum(1 for j in js if j["reads_document_data"])
    xfa = c.get("xfa", {})
    f["xfa_script_count"] = xfa.get("script_count", 0)
    f["xfa_auto_events"] = xfa.get("auto_events", 0)
    dd = c.get("document_data", [])
    f["docdata_max_length"] = max((d["length"] for d in dd), default=0)
    f["docdata_code_like"] = sum(1 for d in dd if d["code_like"])
    f["js_reads_codelike_data"] = int(f["js_reads_document"] > 0 and f["docdata_code_like"] > 0)
    f["unknown_actions"] = len(c.get("unknown_actions", []))
    # ---- step 5: URLs ----
    urls = c.get("urls", [])
    f["url_count"] = len(urls)
    f["url_unique_hosts"] = len({u.get("host") for u in urls})
    for key, col in (("is_ip", "url_ip_host"), ("free_hosting", "url_free_hosting"), ("shortener", "url_shortener"),
                     ("punycode", "url_punycode"), ("brand_outside_host", "url_brand_outside_host"),
                     ("domain_like_text_in_query_or_fragment", "url_domain_in_query"),
                     ("file_ext_in_path_or_fragment", "url_file_ext"), ("in_phish_feed", "url_in_phish_feed")):
        f[col] = sum(1 for u in urls if u.get(key))
    f["url_not_in_top_sites"] = sum(1 for u in urls if not u.get("in_top_sites")) if TOP_SITES else 0
    f["url_http_not_https"] = sum(1 for u in urls if u.get("scheme") == "http")
    f["url_max_length"] = max((u.get("length", 0) for u in urls), default=0)
    f["url_max_entropy"] = max((u.get("entropy", 0) for u in urls), default=0)
    f["url_max_host_entropy"] = max((u.get("host_entropy", 0) for u in urls), default=0)
    f["url_max_digit_ratio"] = max((u.get("digit_ratio", 0) for u in urls), default=0)
    f["url_max_host_hyphens"] = max((u.get("hyphen_count", 0) for u in urls), default=0)
    f["url_max_query_fragment_len"] = max((u.get("query_fragment_length", 0) for u in urls), default=0)
    f["url_max_path_segments"] = max((u.get("path_segments", 0) for u in urls), default=0)
    f["url_max_subdomains"] = max((u.get("subdomain_count", 0) for u in urls), default=0)
    # ---- step 5: launch / embedded / pages ----
    f["url_suspicious_tld"] = sum(1 for u in urls if u.get("suspicious_tld"))
    # ---- merged from pdf_extractor.py v1 ----
    f["js_heap_spray_suspected"] = sum(1 for j in js if j.get("heap_spray_suspected"))
    f["js_max_unescape_count"] = max((j.get("unescape_count", 0) for j in js), default=0)
    imgs = c.get("image_summary", {})
    f["image_objects"] = imgs.get("count", 0)
    f["image_high_entropy"] = imgs.get("high_entropy", 0)
    f["image_max_entropy"] = imgs.get("max_entropy", 0)
    f["image_max_size_ratio"] = imgs.get("max_size_ratio", 0)
    f["image_trailing_data"] = imgs.get("trailing_data", 0)
    f["image_max_trailing_bytes"] = imgs.get("max_trailing_bytes", 0)
    f["image_embedded_magic"] = imgs.get("embedded_magic", 0)
    f["image_rare_filter"] = imgs.get("rare_filter", 0)
    f["image_jbig2"] = imgs.get("jbig2", 0)
    f["image_dimension_mismatch"] = imgs.get("dimension_mismatch", 0)
    f["image_header_invalid"] = imgs.get("header_invalid", 0)
    f["image_unused"] = imgs.get("unused", 0)
    f["submitform_external"] = c.get("submitform_external", 0)
    # ---- QR codes ----
    qr = c.get("qr", {})
    codes = qr.get("codes", [])
    qurls = [x.get("url_analysis", {}) for x in codes if x.get("is_url")]
    f["qr_scan_done"] = int(bool(qr.get("scanned")))
    f["qr_count"] = len(codes)
    f["qr_url_count"] = len(qurls)
    f["qr_non_url_count"] = len(codes) - len(qurls)
    f["qr_url_free_hosting"] = sum(1 for u in qurls if u.get("free_hosting"))
    f["qr_url_shortener"] = sum(1 for u in qurls if u.get("shortener"))
    f["qr_url_suspicious_tld"] = sum(1 for u in qurls if u.get("suspicious_tld"))
    f["qr_url_brand_outside_host"] = sum(1 for u in qurls if u.get("brand_outside_host"))
    f["qr_url_ip_host"] = sum(1 for u in qurls if u.get("is_ip"))
    f["text_from_pymupdf"] = int(c.get("text_source") == "pymupdf")
    f["launch_count"] = len(c.get("launch_actions", []))
    emb = c.get("embedded_files", [])
    f["embedded_count"] = len(emb)
    f["embedded_dangerous_ext"] = sum(1 for e in emb if e["dangerous_extension"])
    f["embedded_executable"] = sum(1 for e in emb if e["magic"] in ("windows_executable", "elf_executable", "script_shebang"))
    f["embedded_office_or_archive"] = sum(1 for e in emb if e["magic"] in ("zip_or_office_openxml", "ole_office_legacy", "rar", "7zip", "rtf"))
    pages = c.get("pages", [])
    f["page_count"] = len(pages)
    for col, key in (("text_chars", "chars"), ("invisible_text_chars", "invisible_chars"),
                     ("tiny_font_chars", "tiny_font_chars"), ("white_text_chars", "white_text_chars"),
                     ("offpage_text_chars", "offpage_chars"), ("annotation_count", "annotations"),
                     ("link_count", "links"), ("image_count", "images")):
        f[col] = sum(p[key] for p in pages)
    f["max_link_coverage"] = max((p["max_link_coverage"] for p in pages), default=0)
    for k in CFG["text_patterns"]:
        f["text_" + k] = sum(p["pattern_hits"].get(k, 0) for p in pages)
    forms = c.get("forms", {})
    f["has_acroform"] = int(bool(forms.get("has_acroform")))
    f["has_xfa"] = int(bool(forms.get("has_xfa")))
    f["form_fields"] = forms.get("field_count", 0)
    md = c.get("metadata", {})
    f["no_producer"] = int(bool(content) and "Producer" not in md)
    f["no_creator"] = int(bool(content) and "Creator" not in md)
    # ---- combination features ----
    f["objects_per_page"] = round(f["num_objects"] / max(f["page_count"], 1), 2)
    payload = f["js_count"] + f["launch_count"] + f["embedded_count"] + f["url_count"]
    f["clean_structure_with_payload"] = int(f["offset_mismatches"] == 0 and f["objects_redefined"] == 0 and
                                            f["structure_errors"] == 0 and payload > 0)
    f["broken_structure_no_payload"] = int((f["offset_mismatches"] + f["structure_errors"] + f["stream_length_issues"] +
                                            f["broken_references"]) > 0 and
                                           (f["js_count"] + f["launch_count"] + f["embedded_count"]) == 0)
    f["qr_is_only_link"] = int(f["qr_url_count"] > 0 and f["link_count"] == 0)
    f["auto_js_plus_external_link"] = int(bool(f["auto_to_javascript"] and (f["click_to_uri"] or f["auto_to_uri"])))
    return f


# --------------------------------------------------------------------------------------
# Run all steps on one file, keeping partial results on timeout/errors (items 1-4, 13-14)
# --------------------------------------------------------------------------------------
def open_data(path):
    size = os.path.getsize(path)
    fh = open(path, "rb")
    if size == 0:
        fh.close()
        return b"", None
    if size > LIMIT["max_file_size_full_analysis"]:
        return mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ), fh  # structure only, no full copy in memory
    data = fh.read()
    fh.close()
    return data, None


def hash_file(path):
    sha, md5 = hashlib.sha256(), hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest(), md5.hexdigest()


def _hex_dump(data: bytes, num_bytes=None) -> str:
    """hexdump -C style view (from pdf_extractor.py v1)."""
    chunk_source = data if num_bytes is None else data[:num_bytes]
    lines = []
    for i in range(0, len(chunk_source), 16):
        chunk = chunk_source[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {i:06x}  {hex_part}  |{ascii_part}|")
    return "\n".join(lines)


def write_readable_source(path: str, out_path: str):
    """Readable source dump (from pdf_extractor.py v1): every object decompressed, object streams
    unpacked, hex-escaped names resolved; large binary streams shown as a 256-byte hex preview."""
    tmp = out_path + ".qdf.tmp"
    try:
        with pikepdf.open(path) as pdf:
            pdf.save(tmp, qdf=True, compress_streams=False,
                     stream_decode_level=pikepdf.StreamDecodeLevel.generalized,
                     object_stream_mode=pikepdf.ObjectStreamMode.disable)
        text = open(tmp, "rb").read().decode("latin-1")

        def shorten(m):
            body = m.group(1)
            if len(body) <= 300:
                return m.group(0)
            b = body.encode("latin-1")
            return (f"stream\n<binary/large stream, {len(b)} bytes - first 256 bytes as hex:>\n"
                    f"{_hex_dump(b, 256)}\n<...{len(b) - 256} more bytes omitted...>\nendstream")
        text = re.sub(r"stream\n(.*?)\nendstream", shorten, text, flags=re.DOTALL)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return None
    except Exception as e:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(f"Failed to generate readable source: {e}")
        return str(e)[:200]
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def new_status():
    return {"complete": False, "status": "incomplete", "steps_completed": [], "steps_failed": {},
            "timeout": False, "crashed": False, "file_too_large": False, "reason": None, "limits_hit": []}


def analyze(path: str, use_alarm=True, source_out=None):
    LIMITS_HIT.clear()
    status = new_status()
    sha, md5 = hash_file(path)
    report = {"file": os.path.basename(path), "sha256": sha, "md5": md5, "analysis_status": status,
              "analyzer": {"version": "2.2", **CFG_INFO}}
    raw = struct = parse_res = graph = content = None
    pdf = fh = None
    size = os.path.getsize(path)
    if size > LIMIT["max_file_size_full_analysis"]:
        status["file_too_large"] = True
        limit_hit("max_file_size_full_analysis", LIMIT["max_file_size_full_analysis"],
                  f"file is {size} bytes: only steps 1-2 run")
    if use_alarm and hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, _timeout_handler)
        signal.alarm(LIMIT["timeout_seconds"])
    try:
        data, fh = open_data(path)
        raw = step1_raw(data)
        status["steps_completed"].append("step1")

        compressed_in = {}
        try:
            struct = step2_structure(data)
            compressed_in = struct.pop("_compressed_in")
            status["steps_completed"].append("step2")
        except AnalysisTimeout:
            raise
        except Exception as e:
            status["steps_failed"]["step2"] = f"{type(e).__name__}: {e}"[:300]

        if not status["file_too_large"]:
            try:
                pdf, parsed = step3_parse(path, compressed_in)
                parse_res = parsed["result"]
                status["steps_completed"].append("step3")
                if pdf is None:
                    status["steps_failed"]["step4"] = status["steps_failed"]["step5"] = "file could not be parsed"
            except AnalysisTimeout:
                raise
            except Exception as e:
                status["steps_failed"]["step3"] = f"{type(e).__name__}: {e}"[:300]

            if pdf is not None:
                for name, fn in (("step4", step4_graph), ("step5", step5_content)):
                    try:
                        val = fn(pdf, parsed)
                        if name == "step4":
                            graph = val
                        else:
                            content = val
                        status["steps_completed"].append(name)
                    except AnalysisTimeout:
                        raise
                    except Exception as e:
                        status["steps_failed"][name] = f"{type(e).__name__}: {e}"[:300]
            if source_out and pdf is not None:
                err = write_readable_source(path, source_out)
                report["readable_source"] = {"file": os.path.basename(source_out), "error": err}
    except AnalysisTimeout:
        status["timeout"] = True
        limit_hit("timeout_seconds", LIMIT["timeout_seconds"],
                  f"stopped after {', '.join(status['steps_completed']) or 'nothing'}")
    finally:
        if use_alarm and hasattr(signal, "SIGALRM"):
            signal.alarm(0)
        try:
            if pdf is not None:
                pdf.close()
            if fh is not None:
                data.close()
                fh.close()
        except Exception:
            pass

    finish_status(status)
    features = build_features(raw, struct, parse_res, graph, content, status)
    report["summary"] = summarize(features, graph, content, status)
    report["step1_raw"] = raw
    report["step2_structure"] = struct
    report["step3_objects"] = {k: v for k, v in (parse_res or {}).items() if k != "names_seen"} or None
    report["step4_graph"] = graph
    report["step5_content"] = content
    return features, report


def finish_status(status):
    status["limits_hit"] = list(LIMITS_HIT)
    analysis_limits = [l for l in status["limits_hit"] if l["kind"] == "analysis"]
    done = set(status["steps_completed"])
    status["complete"] = done == {"step1", "step2", "step3", "step4", "step5"} and not status["steps_failed"] \
        and not status["timeout"] and not status["crashed"] and not analysis_limits
    if status["complete"]:
        status["status"] = "complete"
    else:
        reasons = []
        if status["crashed"]:
            reasons.append("analyzer process crashed or was killed")
        if status["timeout"]:
            reasons.append(f"timeout after {', '.join(status['steps_completed']) or 'no steps'}")
        if status["file_too_large"]:
            reasons.append("file too large: only raw + structure checked")
        for s, err in status["steps_failed"].items():
            reasons.append(f"{s} failed: {err}")
        other = [l for l in analysis_limits if l["limit"] not in ("timeout_seconds", "max_file_size_full_analysis")]
        if other:
            reasons.append(f"{len(other)} analysis limit(s) hit: " + ", ".join(sorted({l['limit'] for l in other})))
        status["reason"] = "; ".join(reasons) or "incomplete"
        status["status"] = "incomplete: " + status["reason"]


def minimal_result(path, crashed_reason, timeout=False):
    """Used by the parent when the worker process died or hung: step 1 only, never lose the file."""
    LIMITS_HIT.clear()
    status = new_status()
    status["crashed"] = True
    status["timeout"] = timeout
    limit_hit("hard_timeout", LIMIT["timeout_seconds"] + LIMIT["hard_timeout_grace_seconds"], crashed_reason)
    sha, md5 = hash_file(path)
    raw = None
    try:
        data, fh = open_data(path)
        raw = step1_raw(data)
        status["steps_completed"].append("step1")
        if fh is not None:
            data.close()
            fh.close()
    except Exception as e:
        status["steps_failed"]["step1"] = str(e)[:300]
    if os.path.getsize(path) > LIMIT["max_file_size_full_analysis"]:
        status["file_too_large"] = True
    finish_status(status)
    features = build_features(raw, None, None, None, None, status)
    report = {"file": os.path.basename(path), "sha256": sha, "md5": md5, "analysis_status": status,
              "analyzer": {"version": "2.2", **CFG_INFO},
              "summary": summarize(features, None, None, status), "step1_raw": raw,
              "step2_structure": None, "step3_objects": None, "step4_graph": None, "step5_content": None}
    return features, report


def summarize(f, graph, content, status) -> list:
    s = []
    if not status["complete"]:
        s.append(f"INCOMPLETE ANALYSIS: {status['reason']}. Treat as suspicious / send to sandbox.")
    if f["header_offset"] > 0:
        s.append(f"Data before %PDF header ({f['header_offset']} bytes)")
    if f["bytes_after_last_eof"] > 0:
        s.append(f"Data after last %%EOF ({f['bytes_after_last_eof']} bytes)")
    if f["xref_sections"] > 1:
        s.append(f"{f['xref_sections'] - 1} incremental update(s)")
    if f["update_added_trigger"]:
        s.append("An incremental update added an automatic trigger (/OpenAction or /AA)")
    if f["offset_mismatches"]:
        s.append(f"{f['offset_mismatches']} xref offset(s) do not point to the right object")
    if f["objects_redefined"]:
        s.append(f"{f['objects_redefined']} object(s) redefined across updates")
    if f["stream_length_issues"]:
        s.append(f"{f['stream_length_issues']} stream(s) with wrong /Length")
    if f["hex_escaped_names"]:
        s.append(f"{f['hex_escaped_names']} hex-escaped name(s) (keyword obfuscation)")
    if f["hidden_keywords"]:
        s.append(f"{f['hidden_keywords']} suspicious keyword(s) only visible after decompression")
    if f["parse_failed"]:
        s.append("Parser could not open the file")
    if f["unknown_actions"]:
        s.append(f"{f['unknown_actions']} action(s) of a type not defined in the PDF specification")
    if graph:
        for c in graph.get("auto_trigger_chains", []):
            s.append(f"AUTOMATIC: {' / '.join(c['payload'])} in object {c['payload_object']} "
                     f"(chain: {' -> '.join(c['chain'])})")
        for c in graph.get("click_trigger_chains", []):
            s.append(f"ON CLICK: {' / '.join(c['payload'])} in object {c['payload_object']}")
    if content:
        for j in content["javascript"]:
            fn = ", ".join(j["suspicious_after_deobfuscation"]) or "none flagged"
            line = f"JavaScript ({j['source']}, object {j['object']}, {j['length']} chars; functions: {fn})"
            if j["deobfuscation_changed_code"]:
                line += f"; obfuscation undone: {', '.join(j['deobfuscation_techniques'])}"
            if j["revealed_by_deobfuscation"]:
                line += f"; hidden functions revealed: {', '.join(j['revealed_by_deobfuscation'])}"
            if j["reads_document_data"]:
                line += f"; reads document data: {', '.join(j['reads_document_data'])}"
            s.append(line)
        if f["js_heap_spray_suspected"]:
            s.append("Heap-spray pattern suspected in JavaScript (many unescape() calls in a long script)")
        for im in content.get("images", []):
            issues = []
            if im["trailing_bytes"]:
                issues.append(f"{im['trailing_bytes']} bytes hidden after the image end marker")
            if im["embedded_signatures"]:
                issues.append("contains signature of " + ", ".join(im["embedded_signatures"]))
            if im["rare_filters"]:
                issues.append("uses rare decoder " + ", ".join(im["rare_filters"]) + " (historic exploit target)")
            if im["dimension_mismatch"] or im["header_invalid"]:
                issues.append("malformed: " + "; ".join(im["notes"]))
            if issues:
                s.append(f"Image object {im['object']}: " + "; ".join(issues)
                         + ("; never displayed on any page" if im["unused"] else ""))
        for code in content.get("qr", {}).get("codes", []):
            if code["is_url"]:
                ua = code.get("url_analysis", {})
                flags = [k for k in ("free_hosting", "is_ip", "shortener", "punycode", "suspicious_tld") if ua.get(k)]
                s.append(f"QR code on page {code['page']} -> host {ua.get('host')}"
                         + (f" [{'; '.join(flags)}]" if flags else "")
                         + (" (the only link in the document)" if f["qr_is_only_link"] else ""))
            else:
                s.append(f"QR code on page {code['page']} with non-URL content")
        if f["submitform_external"]:
            s.append(f"Form submits data to an external address ({f['submitform_external']}x)")
        if content["xfa"].get("auto_events"):
            s.append(f"XFA form with {content['xfa']['auto_events']} automatic event(s)")
        for d in content["document_data"]:
            if d["code_like"]:
                s.append(f"Code-like data in {d['source']} '{d['name']}' ({d['length']} chars)")
        for u in content["urls"]:
            flags = [k for k in ("free_hosting", "is_ip", "shortener", "punycode", "in_phish_feed", "suspicious_tld")
                     if u.get(k)]
            if u.get("brand_outside_host"):
                flags.append("brand name outside host: " + ",".join(u["brand_outside_host"]))
            s.append(f"URL -> host {u.get('host')} {('[' + '; '.join(flags) + ']') if flags else ''}".strip())
        for l in content["launch_actions"]:
            s.append(f"Launch action in object {l['object']}")
        for e in content["embedded_files"]:
            s.append(f"Embedded file {e['filename']} ({e['size']} bytes, type {e['magic']})")
    if f["invisible_text_chars"] or f["tiny_font_chars"] or f["offpage_text_chars"]:
        s.append(f"Hidden text: {f['invisible_text_chars']} invisible, {f['tiny_font_chars']} tiny, "
                 f"{f['offpage_text_chars']} off-page characters")
    for k in ("text_cmd_powershell", "text_clickfix_instructions", "text_script_tag", "text_prompt_injection",
              "text_reader_lure"):
        if f.get(k):
            s.append(f"Page text matches '{k[5:]}' pattern ({f[k]}x)")
    return s


# --------------------------------------------------------------------------------------
# Worker process: a hard kill protects against hangs/crashes inside C code (qpdf)
# --------------------------------------------------------------------------------------
def _worker(path, config_path, conn, source_out=None):
    try:
        load_config(config_path)
        conn.send(("ok", analyze(path, source_out=source_out)))
    except Exception as e:
        conn.send(("error", f"{type(e).__name__}: {e}"))
    finally:
        conn.close()


def analyze_isolated(path, config_path, source_out=None):
    ctx = mp.get_context("fork") if hasattr(os, "fork") else mp.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    p = ctx.Process(target=_worker, args=(path, config_path, child, source_out), daemon=True)
    p.start()
    child.close()
    hard = LIMIT["timeout_seconds"] + LIMIT["hard_timeout_grace_seconds"]
    try:
        if parent.poll(hard):
            kind, payload = parent.recv()
            p.join(5)
            if kind == "ok":
                return payload
            return minimal_result(path, f"worker error: {payload}")
        p.kill()
        p.join(5)
        return minimal_result(path, f"no result after {hard}s: worker killed", timeout=True)
    except (EOFError, OSError):
        p.join(5)
        return minimal_result(path, f"worker process died (exit code {p.exitcode})")
    finally:
        parent.close()


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Static PDF analyzer (steps 1-5) -> ML features + detailed report")
    ap.add_argument("input", help="a PDF file or a folder of PDFs")
    ap.add_argument("-o", "--out", default="analysis_output", help="output folder")
    ap.add_argument("--label", default=None, help="label column for training, e.g. malicious / clean")
    ap.add_argument("--features-file", default="features.csv", help="name of the ML feature file")
    ap.add_argument("--config", default=None, help="config file (default: config.json next to this script)")
    ap.add_argument("--dump-source", action="store_true",
                    help="also write a readable source file per PDF (decompressed objects, hex previews)")
    ap.add_argument("--no-isolation", action="store_true", help="run in this process (easier debugging, no hard kill)")
    args = ap.parse_args()
    config_path = os.path.abspath(args.config or os.path.join(SCRIPT_DIR, "config.json"))
    load_config(config_path)
    print(f"config {CFG_INFO['config_version']}  top_sites={CFG_INFO['top_sites_loaded']}  "
          f"phish_feed={CFG_INFO['phish_feed_loaded']}  jsbeautifier={CFG_INFO['jsbeautifier_available']}  "
          f"pymupdf={pymupdf is not None}  opencv={cv2 is not None}")

    files = sorted(os.path.join(r, n) for r, _, fs in os.walk(args.input) for n in fs) \
        if os.path.isdir(args.input) else [args.input]
    os.makedirs(os.path.join(args.out, "reports"), exist_ok=True)
    csv_path = os.path.join(args.out, args.features_file)
    rows = []
    for i, path in enumerate(files, 1):
        name = os.path.basename(path)
        t0 = time.time()
        src = None
        if args.dump_source:
            os.makedirs(os.path.join(args.out, "sources"), exist_ok=True)
            src = os.path.join(args.out, "sources", f"{os.path.splitext(name)[0]}_source.txt")
        try:
            features, report = analyze(path, source_out=src) if args.no_isolation \
                else analyze_isolated(path, config_path, src)
        except Exception as e:  # last resort: still record the file
            features, report = minimal_result(path, f"unexpected error: {type(e).__name__}: {e}")
        row = {"file": name, "sha256": report["sha256"]}
        row.update(features)
        if args.label is not None:
            row["label"] = args.label
        rows.append(row)
        rpath = os.path.join(args.out, "reports", f"{os.path.splitext(name)[0]}_{report['sha256'][:8]}_report.json")
        with open(rpath, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=str, ensure_ascii=False)
        st = report["analysis_status"]
        tag = "OK        " if st["complete"] else "INCOMPLETE"
        print(f"[{i}/{len(files)}] {tag} {name}  ({time.time() - t0:.1f}s, {len(report['summary'])} finding(s))"
              + ("" if st["complete"] else f"  -> {st['reason']}"))

    if not rows:
        print("No files analyzed.")
        return
    existing, header = [], list(rows[0].keys())
    if os.path.exists(csv_path):
        with open(csv_path, newline="", encoding="utf-8") as fh:
            rd = csv.DictReader(fh)
            existing = list(rd)
            for col in rd.fieldnames or []:
                if col not in header:
                    header.append(col)
    for r in rows:
        for col in r:
            if col not in header:
                header.append(col)
    if "label" in header:  # keep label as the last column
        header.remove("label")
        header.append("label")
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=header, restval=0)
        w.writeheader()
        for r in existing + rows:
            w.writerow(r)
    incomplete = sum(1 for r in rows if not r["analysis_complete"])
    print(f"\nML features : {csv_path}  ({len(existing) + len(rows)} rows, {len(header)} columns)")
    print(f"Reports     : {os.path.join(args.out, 'reports')}/")
    if incomplete:
        print(f"Incomplete  : {incomplete} file(s) - see analysis_status in their reports")


if __name__ == "__main__":
    main()
