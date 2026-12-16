# src/

Source code for the phishing / malicious web-page detection project.

* `config.py` paths and settings (override with `PHISHING_DATA_ROOT`, `PHISHING_MANIFEST`, `PHISHING_SAMPLE`)
* `build_manifest.py` builds the cleaned, deduplicated manifest with train/val/test splits
* `features.py` static feature extraction from raw HTML (text only, nothing is executed) and the feature dictionary
* `evaluation.py` metrics, threshold selection, bootstrap intervals and proxy-group audit helpers
