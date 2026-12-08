#!/usr/bin/env python3
"""
mb_download.py - Download recent PDF malware samples from MalwareBazaar for research.

What it does:
  1. asks MalwareBazaar for the most recent samples of file type "pdf" (up to 1000 hashes)
  2. downloads each sample as a PASSWORD-PROTECTED ZIP (password: infected)
  3. NEVER extracts anything - the samples stay encrypted until you unzip them yourself
     inside the isolated VM with the network turned off
  4. writes metadata.csv (hash, first seen date, malware family, tags) for your report

You need a free Auth-Key from https://auth.abuse.ch/  (log in, then copy your key).

Usage (network ON only while this runs):
    python mb_download.py --auth-key YOUR_KEY --out ~/capstone/incoming_recent --max 600

Afterwards: turn the network OFF, then extract with
    cd ~/capstone/incoming_recent && for z in *.zip; do 7z x -pinfected -o../malicious_recent -y "$z" > /dev/null; done

MalwareBazaar has a daily download limit. If the script stops early, run it again tomorrow:
it skips files that are already downloaded.
"""

import argparse
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://mb-api.abuse.ch/api/v1/"


def post(api, key, fields, timeout=120, retries=3, wait=60):
    """POST to the API. Server-side errors (5xx) are retried after a pause."""
    data = urllib.parse.urlencode(fields).encode()
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(api, data=data, headers={"Auth-Key": key, "User-Agent": "pdf-capstone-research"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code >= 500 and attempt < retries:
                print(f"  server error HTTP {e.code} (MalwareBazaar side) - waiting {wait}s, retry {attempt}/{retries - 1}")
                time.sleep(wait)
                continue
            raise


def main():
    ap = argparse.ArgumentParser(description="Download recent PDF samples from MalwareBazaar (kept as encrypted ZIPs)")
    ap.add_argument("--auth-key", default=os.environ.get("MB_AUTH_KEY"), help="abuse.ch Auth-Key (or set MB_AUTH_KEY)")
    ap.add_argument("--out", default="incoming_recent", help="folder for the encrypted ZIPs")
    ap.add_argument("--max", type=int, default=600, help="how many samples to download")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds to wait between downloads (be polite)")
    ap.add_argument("--tag", default=None,
                    help="list samples by TAG instead of by file type (e.g. --tag pdf); only PDF files are kept")
    ap.add_argument("--limit", type=int, default=1000,
                    help="how many samples to ask the server to list (smaller = lighter request)")
    ap.add_argument("--api", default=API, help=argparse.SUPPRESS)
    args = ap.parse_args()
    if not args.auth_key:
        sys.exit("Auth-Key missing. Get a free key at https://auth.abuse.ch/ and pass --auth-key YOUR_KEY")
    out = os.path.expanduser(args.out)
    os.makedirs(out, exist_ok=True)

    # ---- 1. list recent PDF samples ----
    print("Asking MalwareBazaar for recent PDF samples...")
    try:
        query = {"query": "get_taginfo", "tag": args.tag, "limit": args.limit} if args.tag else \
            {"query": "get_file_type", "file_type": "pdf", "limit": args.limit}
        raw = post(args.api, args.auth_key, query)
        listing = json.loads(raw)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            sys.exit(f"Request refused: HTTP {e.code} {e.reason}. Check your Auth-Key.")
        if e.code == 429:
            sys.exit("HTTP 429: too many requests (rate limit). Wait a few hours before trying again.")
        if e.code >= 500:
            sys.exit(f"HTTP {e.code} {e.reason}: MalwareBazaar's server is having problems (not your key). "
                     "Try again later, or ask for fewer samples with --limit 200.")
        sys.exit(f"Request failed: HTTP {e.code} {e.reason}.")
    except Exception as e:
        sys.exit(f"Request failed: {e}. Is the network on?")
    status = listing.get("query_status")
    if status != "ok":
        sys.exit(f"MalwareBazaar answered: {status}. (illegal/unknown key -> check the Auth-Key)")
    samples = listing.get("data", [])
    if args.tag:  # a tag can cover any file type: keep PDFs only
        samples = [x for x in samples if (x.get("file_type") or "").lower() == "pdf"]
    print(f"  {len(samples)} PDF samples listed")

    # ---- 2. metadata for the report ----
    meta_path = os.path.join(out, "metadata.csv")
    known = set()
    if os.path.exists(meta_path):  # keep metadata from earlier runs, add only new samples
        with open(meta_path, newline="", encoding="utf-8") as fh:
            known = {row[0] for row in csv.reader(fh) if row}
    with open(meta_path, "a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if not known:
            w.writerow(["sha256", "first_seen", "file_name", "signature", "tags", "file_size"])
        for s in samples:
            if s.get("sha256_hash") in known:
                continue
            w.writerow([s.get("sha256_hash"), s.get("first_seen"), s.get("file_name"), s.get("signature"),
                        " ".join(s.get("tags") or []), s.get("file_size")])
    print(f"  metadata saved to {meta_path}")

    # ---- 3. download as encrypted ZIPs (never extracted here) ----
    done = skipped = failed = 0
    for s in samples:
        if done >= args.max:
            break
        sha = s.get("sha256_hash")
        if not sha:
            continue
        path = os.path.join(out, f"{sha}.zip")
        if os.path.exists(path) and os.path.getsize(path) > 0:
            skipped += 1
            done += 1
            continue
        try:
            blob = post(args.api, args.auth_key, {"query": "get_file", "sha256_hash": sha})
        except Exception as e:
            failed += 1
            print(f"  failed {sha[:12]}...: {e}")
            if failed >= 10:
                print("Too many failures in a row - stopping. Check the network or try again later.")
                break
            continue
        if blob[:2] != b"PK":  # not a ZIP: the API sent a JSON message instead (e.g. daily limit reached)
            try:
                msg = json.loads(blob).get("query_status", "unknown answer")
            except Exception:
                msg = blob[:100].decode("latin-1")
            print(f"  MalwareBazaar answered '{msg}' for {sha[:12]}...")
            if "file_not_found" in str(msg):
                continue
            print("Stopping (probably the daily download limit). Run the script again later - it resumes.")
            break
        with open(path, "wb") as fh:
            fh.write(blob)
        failed = 0
        done += 1
        if done % 25 == 0:
            print(f"  {done} / {min(args.max, len(samples))} downloaded")
        time.sleep(args.delay)

    print(f"\nFinished: {done} sample ZIPs in {out} ({skipped} were already there).")
    print("The ZIPs are encrypted (password: infected). Turn the network OFF before extracting.")


if __name__ == "__main__":
    main()
