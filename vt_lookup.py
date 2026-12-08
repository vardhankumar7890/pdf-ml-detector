#!/usr/bin/env python3
"""
vt_lookup.py - second opinion on the labels, by HASH ONLY (no file is ever uploaded).

Run it on your normal computer, NOT in the VM (the VM stays offline). Needs only Python 3.
Get a free VirusTotal key (account -> API key). The script asks for the key without showing it.
Free keys allow 4 requests per minute, so 160 hashes take about 40 minutes. It saves after every hash and
can be stopped (Ctrl+C) and restarted: finished hashes are skipped.

  python vt_lookup.py vt_queue.csv --out vt_results.csv
"""
import argparse
import csv
import getpass
import json
import os
import time
import urllib.error
import urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("queue")
ap.add_argument("--out", default="vt_results.csv")
ap.add_argument("--wait", type=float, default=16.0, help="seconds between requests (free key: 15+)")
a = ap.parse_args()

key = os.environ.get("VT_API_KEY") or getpass.getpass("VirusTotal API key (typing is hidden): ").strip()
cols = ["sha256", "group", "score", "status", "malicious", "suspicious", "harmless", "undetected",
        "threat_label", "type", "first_seen", "name"]
rows = list(csv.DictReader(open(a.queue, encoding="utf-8-sig")))
done = {}
if os.path.exists(a.out):
    for r in csv.DictReader(open(a.out, encoding="utf-8")):
        done[r["sha256"]] = r
fh = open(a.out, "a", newline="", encoding="utf-8")
w = csv.DictWriter(fh, fieldnames=cols)
if not done:
    w.writeheader()


def lookup(sha):
    req = urllib.request.Request("https://www.virustotal.com/api/v3/files/" + sha, headers={"x-apikey": key})
    try:
        d = json.load(urllib.request.urlopen(req, timeout=60))["data"]["attributes"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"status": "not_found"}
        if e.code == 429:
            return {"status": "rate_limited"}
        return {"status": f"http_{e.code}"}
    except Exception as e:
        return {"status": "error_" + type(e).__name__}
    st = d.get("last_analysis_stats", {})
    return {"status": "ok", "malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0),
            "harmless": st.get("harmless", 0), "undetected": st.get("undetected", 0),
            "threat_label": (d.get("popular_threat_classification") or {}).get("suggested_threat_label", ""),
            "type": d.get("type_description", ""), "first_seen": d.get("first_submission_date", ""),
            "name": d.get("meaningful_name", "")}


todo = [r for r in rows if r["sha256"] not in done or done[r["sha256"]]["status"] in ("rate_limited",)]
print(f"{len(rows)} hashes, {len(done)} already done, {len(todo)} to look up (about {len(todo) * a.wait / 60:.0f} min)")
for i, r in enumerate(todo, 1):
    res = lookup(r["sha256"])
    if res["status"] == "rate_limited":
        print("  rate limited, waiting 70 s")
        time.sleep(70)
        res = lookup(r["sha256"])
    row = {c: "" for c in cols}
    row.update({"sha256": r["sha256"], "group": r["group"], "score": r["score"]}, **res)
    w.writerow(row)
    fh.flush()
    done[r["sha256"]] = row
    print(f"  {i}/{len(todo)} {r['group']:7} {res['status']} malicious={res.get('malicious', '')}")
    time.sleep(a.wait)
fh.close()

print("\nSummary (share of hashes found by VirusTotal with at least N engines saying malicious):")
for g in ("missed", "caught", "clean"):
    rs = [r for r in done.values() if r["group"] == g]
    ok = [r for r in rs if r["status"] == "ok"]
    if not rs:
        continue
    m = [int(r["malicious"] or 0) for r in ok]
    print(f"  {g:7} {len(rs)} hashes, {len(ok)} known to VT; "
          f">=1 engine: {sum(x >= 1 for x in m)}, >=5: {sum(x >= 5 for x in m)}, >=10: {sum(x >= 10 for x in m)}; "
          f"0 engines: {sum(x == 0 for x in m)}; not found: {sum(r['status'] == 'not_found' for r in rs)}")
