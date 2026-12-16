"""Static feature extraction from raw HTML. Pages are parsed as TEXT with regular
expressions only: nothing is rendered, executed or fetched."""
import math
import re
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd

R = re.IGNORECASE | re.DOTALL
SCRIPT_BLOCK = re.compile(rb"<script\b([^>]*)>(.*?)</script>", R)
TAG = re.compile(rb"<\s*([a-zA-Z][a-zA-Z0-9]*)")
INPUT = re.compile(rb"<input\b([^>]*)>", R)
FORM = re.compile(rb"<form\b([^>]*)>", R)
HREF = re.compile(rb"(?:href|src)\s*=\s*[\"']?\s*(https?:)?//", R)
TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", R)
STRIP = re.compile(rb"<(script|style)\b.*?</\1>|<[^>]+>", R)

FEATURE_DICTIONARY = {
    "size_bytes": ("int", "bytes", ">=200", "Raw file size"),
    "n_tags": ("int", "count", ">=0", "Number of opening HTML tags"),
    "n_script": ("int", "count", ">=0", "Number of <script> blocks"),
    "n_script_external": ("int", "count", ">=0", "<script> blocks with a src attribute"),
    "script_chars": ("int", "chars", ">=0", "Total characters inside inline scripts"),
    "script_entropy": ("float", "bits/char", "0-8", "Shannon entropy of inline script text (obfuscation cue)"),
    "script_nonalnum_ratio": ("float", "ratio", "0-1", "Share of non-alphanumeric characters in scripts"),
    "n_form": ("int", "count", ">=0", "Number of <form> elements"),
    "n_form_external_action": ("int", "count", ">=0", "Forms whose action points to an absolute URL"),
    "n_input": ("int", "count", ">=0", "Number of <input> elements"),
    "n_password": ("int", "count", ">=0", "Inputs of type password"),
    "n_hidden_input": ("int", "count", ">=0", "Inputs of type hidden"),
    "n_iframe": ("int", "count", ">=0", "Number of <iframe> elements"),
    "n_links_external": ("int", "count", ">=0", "href/src attributes pointing to absolute URLs"),
    "n_meta_refresh": ("int", "count", ">=0", "Meta refresh redirects"),
    "n_eval": ("int", "count", ">=0", "Occurrences of eval( / Function("),
    "n_unescape_atob": ("int", "count", ">=0", "Occurrences of unescape( / atob("),
    "n_charcode": ("int", "count", ">=0", "Occurrences of fromCharCode"),
    "n_doc_write": ("int", "count", ">=0", "Occurrences of document.write("),
    "n_location_assign": ("int", "count", ">=0", "Occurrences of window/document .location assignments"),
    "n_hex_escape": ("int", "count", ">=0", "Hex/unicode escape sequences (\\x41, \\u0041)"),
    "title_len": ("int", "chars", ">=0", "Length of <title>"),
    "text_len": ("int", "chars", ">=0", "Length of visible text"),
    "link_density": ("float", "ratio", ">=0", "External links per 1000 characters of text"),
}
SHALLOW_FEATURES = ["size_bytes", "n_form", "n_password", "n_input", "n_iframe"]


def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c, n = Counter(b), len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def extract(data: bytes) -> dict:
    scripts = SCRIPT_BLOCK.findall(data)
    inline = b"\n".join(body for attrs, body in scripts if b"src" not in attrs.lower())
    inputs = [a.lower() for a in INPUT.findall(data)]
    forms = [a.lower() for a in FORM.findall(data)]
    text = STRIP.sub(b" ", data)
    title = TITLE.search(data)
    lo = data.lower()
    n_ext = len(HREF.findall(data))
    alnum = sum(ch in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" for ch in inline[:200000])
    return {
        "size_bytes": len(data),
        "n_tags": len(TAG.findall(data)),
        "n_script": len(scripts),
        "n_script_external": sum(1 for a, _ in scripts if b"src" in a.lower()),
        "script_chars": len(inline),
        "script_entropy": _entropy(inline[:200000]),
        "script_nonalnum_ratio": (1 - alnum / min(len(inline), 200000)) if inline else 0.0,
        "n_form": len(forms),
        "n_form_external_action": sum(1 for a in forms if re.search(rb"action\s*=\s*[\"']?\s*(https?:)?//", a)),
        "n_input": len(inputs),
        "n_password": sum(1 for a in inputs if b"password" in a),
        "n_hidden_input": sum(1 for a in inputs if b"hidden" in a),
        "n_iframe": lo.count(b"<iframe"),
        "n_links_external": n_ext,
        "n_meta_refresh": len(re.findall(rb"http-equiv\s*=\s*[\"']?refresh", lo)),
        "n_eval": lo.count(b"eval(") + lo.count(b"function("),
        "n_unescape_atob": lo.count(b"unescape(") + lo.count(b"atob("),
        "n_charcode": lo.count(b"fromcharcode"),
        "n_doc_write": lo.count(b"document.write("),
        "n_location_assign": len(re.findall(rb"(?:window|document)\.location\s*=", lo)),
        "n_hex_escape": len(re.findall(rb"\\x[0-9a-f]{2}|\\u[0-9a-f]{4}", lo)),
        "title_len": len(title.group(1)) if title else 0,
        "text_len": len(text),
        "link_density": 1000 * n_ext / max(len(text), 1),
    }


def _extract_path(path):
    return extract(Path(path).read_bytes())


def extract_many(paths, workers=8) -> pd.DataFrame:
    with Pool(workers) as pool:
        rows = pool.map(_extract_path, [str(p) for p in paths], chunksize=100)
    return pd.DataFrame(rows).astype(float)


def add_engineered(df: pd.DataFrame) -> pd.DataFrame:
    """Domain-derived features used in Step 3 (feature engineering)."""
    out = df.copy()
    out["log_size"] = np.log1p(out["size_bytes"])
    out["script_share"] = out["script_chars"] / out["size_bytes"].clip(lower=1)
    out["has_password"] = (out["n_password"] > 0).astype(float)
    out["form_with_password"] = ((out["n_form"] > 0) & (out["n_password"] > 0)).astype(float)
    out["obfuscation_score"] = out[["n_eval", "n_unescape_atob", "n_charcode", "n_hex_escape"]].sum(axis=1)
    out["log_obfuscation"] = np.log1p(out["obfuscation_score"])
    return out
