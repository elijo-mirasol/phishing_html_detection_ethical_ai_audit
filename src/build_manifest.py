"""Build the cleaned, deduplicated manifest of HTML files with train/val/test splits.

Files are only READ as bytes. They are never rendered or executed.

Usage:
    python src/build_manifest.py --data-root /path/to/Dataset
"""
import argparse
import collections
import csv
import hashlib
import os
import re
from multiprocessing import Pool
from pathlib import Path

from config import DATA_ROOT, MANIFEST_PATH, MIN_BYTES, VAL_FRACTION

HTML_MARKER = re.compile(rb"<html|<!doctype html|<body|<head", re.I)
D1_DIR = "html_content"                                   # Kaggle: Phishing Site HTML Content
D2_DIR = os.path.join("02 Phishing_dataset", "Phishing_dataset")  # Kaggle: Phishing_dataset


def scan(item):
    dataset, label, year, path = item
    data = Path(path).read_bytes()
    try:
        data.decode("utf-8")
        utf8 = 1
    except UnicodeDecodeError:
        utf8 = 0
    return {
        "dataset": dataset, "label": label, "year": year, "path": path,
        "size": len(data), "md5": hashlib.md5(data).hexdigest(),
        "has_html": int(bool(HTML_MARKER.search(data[:5000]))), "utf8": utf8,
    }


def collect(root: Path):
    items = []
    for cls, label in (("genuine_site_0", "benign"), ("phishing_site_1", "malicious")):
        folder = root / D1_DIR / cls
        items += [("d01", label, "", str(p)) for p in folder.iterdir() if not p.name.startswith(".")]
    base2 = root / D2_DIR
    for dirpath, _, files in os.walk(base2):
        rel = Path(dirpath).relative_to(base2).parts
        if len(rel) < 2:
            continue
        label, year = rel[0], rel[1]
        items += [("d02", label, year, os.path.join(dirpath, f)) for f in files if f.endswith(".htm")]
    return items


def prefer(r):
    ext_rank = 0 if r["path"].endswith((".html", ".htm")) else 1   # prefer .html over .txt copies
    return (ext_rank, r["year"] or "9999", r["path"])


def main(root: Path, out: Path):
    rows = Pool(8).map(scan, collect(root), chunksize=200)

    labels = collections.defaultdict(set)
    for r in rows:
        labels[r["md5"]].add(r["label"])
    conflict = {h for h, s in labels.items() if len(s) > 1}      # same content under both labels

    dropped, kept = collections.Counter(), []
    for r in rows:
        if r["md5"] in conflict:
            dropped["label_conflict"] += 1
        elif r["size"] < MIN_BYTES:
            dropped["tiny"] += 1
        elif not r["has_html"]:
            dropped["no_html_markers"] += 1
        else:
            kept.append(r)

    best = {}
    for r in sorted(kept, key=lambda r: (r["dataset"] != "d02",) + prefer(r)):
        if r["md5"] in best:
            dropped["duplicate"] += 1
        else:
            best[r["md5"]] = r
    final = list(best.values())

    for r in final:
        if r["dataset"] == "d01":
            r["split"] = "external_test"          # older, independent source
        elif r["year"] == "2020":
            r["split"] = "test_2020"              # temporal hold-out
        else:
            r["split"] = "val" if int(r["md5"], 16) % 100 < VAL_FRACTION else "train"
        r["file"] = os.path.relpath(r["path"], root)
    final.sort(key=lambda r: (r["dataset"], r["label"], r["year"], r["file"]))

    out.parent.mkdir(parents=True, exist_ok=True)
    cols = ["dataset", "label", "year", "split", "file", "size", "md5", "utf8"]
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(final)
    print(f"scanned={len(rows)} kept={len(final)} conflicting_hashes={len(conflict)} dropped={dict(dropped)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-root", type=Path, default=DATA_ROOT)
    ap.add_argument("--out", type=Path, default=MANIFEST_PATH)
    a = ap.parse_args()
    main(a.data_root, a.out)
