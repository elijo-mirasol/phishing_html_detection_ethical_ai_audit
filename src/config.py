"""Central configuration. Paths are configurable through environment variables
so no machine-specific path is hard-coded."""
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Folder that contains the downloaded Kaggle datasets (html_content/ and
# "02 Phishing_dataset/"). Set PHISHING_DATA_ROOT to point at it.
DATA_ROOT = Path(os.environ.get("PHISHING_DATA_ROOT", REPO_ROOT / "data" / "raw"))

# Cleaned manifest produced by src/build_manifest.py (not committed: ~30 MB).
MANIFEST_PATH = Path(os.environ.get("PHISHING_MANIFEST", REPO_ROOT / "data" / "manifest_clean.csv"))

# Cache of extracted numeric features (not committed).
FEATURES_PATH = Path(os.environ.get("PHISHING_FEATURES", REPO_ROOT / "data" / "features.csv.gz"))

MODELS_DIR = REPO_ROOT / "models"
IMAGES_DIR = REPO_ROOT / "images"
REPORTS_DIR = REPO_ROOT / "reports"

RANDOM_STATE = 42
MIN_BYTES = 200          # files smaller than this are treated as stubs / error pages
VAL_FRACTION = 15        # percent of 2018-2019 pages (by content hash) used for validation
TARGET_FPR = 0.01        # operating point: at most 1% of benign pages wrongly flagged

# Optional quick-run switch: PHISHING_SAMPLE=300 keeps 300 pages per
# (dataset, label, split) so the notebook runs in minutes instead of hours.
SAMPLE_PER_GROUP = int(os.environ.get("PHISHING_SAMPLE", "0")) or None
