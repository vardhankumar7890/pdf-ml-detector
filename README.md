# Static Malicious PDF Detection with Machine Learning

A static analyzer and explained classifier for malicious PDF files, built as a master's capstone project
(Wright State University, MS in Cybersecurity). It reads a PDF **without opening or running it**, extracts 210
features, scores the file with a random forest, and shows the verdict together with the reasons behind it.

> **Warning.** PDFs can be hostile. Run everything in an isolated virtual machine with the network off, copy samples
> in as closed archives, and never open a sample in a PDF reader. The scripts only read files and count bytes, but
> the safe-handling rules still apply.

## What is in this repository

| File | Purpose |
|---|---|
| `mb_download.py` | Downloads recent PDF samples from MalwareBazaar as password-protected ZIPs (never extracts them). Needs a free abuse.ch Auth-Key, passed with `--auth-key` or the `MB_AUTH_KEY` environment variable; no key is stored in the code |
| `make_groups.py` | Writes `groups.csv` (`sha256,group`) from folders given as `GROUP=FOLDER` |
| `pdf_analyzer.py`, `config.json` | Static analyzer (v2.2): raw bytes, cross-reference structure, every object, reference graph and trigger-to-payload chains, content (scripts, links, QR codes, text, images). Writes `features.csv` and one JSON report per file |
| `train_model.py` | Trains and evaluates logistic regression, decision tree and random forest (locked 80/20 split, seed 42) |
| `cv_by_group.py` | Out-of-fold evaluation by group (old vs recent files) |
| `risk_levels.py` | Three-level verdict (clean / suspicious / malicious, cutoffs 0.30 and 0.70) |
| `scan_pdf.py` | Explained report (`report.html`) for one file or a folder |
| `scan_ui.py` | Upload page: choose one or several PDFs in a browser and get the report |
| `modern_*.py`, `lure_lab.py`, `ocr_inspect.py`, `inspect_misses.py` | Pilot study on recent "lure" files: content, layout, OCR and decoded-stream features, campaign-aware evaluation, analysis of missed files |
| `export_hashes.py`, `vt_lookup.py`, `vt_labels.py` | Label check by hash lookup (hashes only, no file is uploaded) |

## Data and model

* `data/` holds the feature files of the study (structural features of all files, extra features of the recent files)
  and the group lists (`sha256,group`). They carry the SHA-256 and file name of every sample, which identify the
  samples in the public collections they came from: Contagio (legacy malicious PDFs), MalwareBazaar (recent malicious
  PDFs) and SafeDocs (clean PDFs).
* `model_v3/model.joblib` is the trained random forest. It is a pickled object: load only model files you built
  yourself or trust.
* **The PDF files themselves are not published.** The malicious ones are unsafe to share. Look the hashes up in the
  original collections if you want the files.
* The per-file results of the antivirus hash lookup are not included.

## Install

Python 3.12 on Ubuntu 24.04 was used.

```bash
python3 -m venv pdf_env && source pdf_env/bin/activate
pip install -r requirements.txt
```

The OCR experiment (`modern_ocr.py`) also needs Tesseract (`sudo apt install tesseract-ocr`) and `pytesseract`.
Neither is used by the scanner.

## Use

```bash
# 0. (optional) download recent samples as encrypted ZIPs, then extract them ONLY in the isolated VM with the network off
python mb_download.py --out incoming_recent --max 600     # key from the MB_AUTH_KEY environment variable
python make_groups.py --out groups.csv recent=<folder_malicious> recent=<folder_clean>

# 1. analyze a folder of PDFs (add --label malicious / clean to build training data)
python pdf_analyzer.py <folder> -o analysis_out --label clean --features-file features.csv

# 2. train and evaluate (uses a features file and a groups file: sha256,group)
python train_model.py --data data/features_v3.csv --groups data/groups_v3.csv --out model_v3

# 3. scan a file or a folder and get the explained report
python scan_pdf.py sample.pdf --model model_v3/model.joblib --out scan_out
#    -> scan_out/report.html and scan_out/scan_results.csv  (use a new --out for each run)

# 4. or use the upload page, then open http://127.0.0.1:8765 in the browser of the isolated machine
python scan_ui.py --model model_v3/model.joblib
```

Reading the verdict: the score is the share of trees in the random forest that vote malicious. Below 0.30 the verdict
is clean, from 0.30 to 0.70 suspicious (review the file), and from 0.70 malicious. Change the cutoffs with `--low`
and `--high`. The model file is a pickled object: load only model files you built yourself or trust.

Scanning never changes the model. Training happens only when you run `train_model.py` on labeled data.

## Results in short

* Old exploit files (Contagio): almost all detected.
* Recent lure files (MalwareBazaar): about 60% detected outright and about 80% when files marked "suspicious" are
  counted, with about 1.5-3% false alarms on recent clean files.
* The files that are still missed look like ordinary documents by structure, text, layout, reputation lists, OCR text
  and decoded-stream contents, yet most are flagged by many antivirus engines in a hash lookup. What makes them
  harmful probably lies outside what a static view shows (for example where a link leads).
* Scanning is static only. A clean verdict does **not** mean a file is safe.

See the project report for the full method, experiments and limits.

## Repeat the pilot study (recent files only)

```bash
python lure_lab.py --data data/recent_rep.csv --groups data/groups_v3.csv --out lab \
    --modern data/modern.csv --visual data/visual.csv --ocr data/ocr.csv --streams data/streams.csv \
    --repeats 3 --drop-length
```

## License

Code: MIT (see `LICENSE`). Feature files in `data/`: CC BY 4.0. The underlying samples stay under the terms of their
original collections.

## Author

Leela Vardhan Kumar Sure, MS Cybersecurity, Wright State University. Capstone advisor: Dr. Junjie Zhang.
