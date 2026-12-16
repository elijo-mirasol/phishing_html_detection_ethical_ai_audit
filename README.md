# Phishing and Malicious Web-Page Detection from HTML, with an Ethical AI Fairness Audit

> All numbers below come from `models/metrics.json`, produced by the executed notebook on the full cleaned data (160,979 unique pages).

## Project Overview
This project builds a machine-learning risk scorer that flags phishing and malicious HTML/JavaScript pages from static page features. The case platform is **DropRegion** (dropregion.com), where users publish single-file HTML pages. The model is intended as a pre-publication risk score that complements pattern-based scanning and routes high-risk pages to human review.

## Problem Statement
Pattern-based scanning detects known malicious signatures but is weak against new, modified or obfuscated pages. The objective is to catch malicious pages while keeping false alarms on legitimate creators low.

**Task type:** supervised binary classification (with a benign-only anomaly-detection comparison).
**Target:** `0` = benign page, `1` = malicious / phishing page.
**Metrics:** average precision (PR-AUC), recall at a fixed false-positive rate (FPR <= 1%), precision, F1, ROC-AUC.

## Dataset
Public Kaggle datasets only. **No DropRegion data and no synthetic data are used.**
* [Phishing_dataset](https://www.kaggle.com/datasets/asifejazitu/phishing-dataset) (D02): HTML files (2018-2020), malicious pages from PhishTank-confirmed URLs.
* [Phishing Site HTML Content](https://www.kaggle.com/datasets/zackyzac/phishing-site-html-content) (D01): genuine and phishing HTML (about 2011).

The raw files are **not** stored in this repository (they contain live malicious HTML). See `data/README.md` for download and rebuild instructions.

## Tools and Technologies
Python, pandas, NumPy, scikit-learn, matplotlib, seaborn, Jupyter Notebook (SHAP for explainability; optional: XGBoost).

## Method
1. Clean: remove content that carries both labels, stubs and non-HTML files; keep one copy per content hash.
2. Split by content hash: train/validation = D02 2018-2019, temporal test = D02 2020, external test = D01.
3. Extract static features (structure, script/obfuscation, links); feature selection, PCA.
4. Compare baselines (dummy, shallow logistic regression, signature-style rule) with logistic regression, random forest and gradient boosting.
5. Choose the model and threshold on validation; evaluate each test set once.
6. Explainability (permutation importance and SHAP) and a proxy-group fairness audit.

## Model Results
Selected model: **Random Forest**, chosen on validation average precision after a randomised hyperparameter search on validation only (22 trials, `models/tuning_results.csv`; tuned Random Forest AP 0.9939 against 0.9937 with default settings). The operating threshold (0.762) was set on validation for a false-positive rate of 1% or less, then locked before scoring each test set once.

| Test set (locked FPR<=1% threshold) | Precision | Recall | FPR | AP | ROC-AUC |
|---|---|---|---|---|---|
| Validation (D02 2018-2019) | 98.7% | 90.9% | 1.0% | 0.994 | 0.995 |
| Temporal test (D02 2020) | 86.9% | 80.0% | 13.7% | 0.895 | 0.928 |
| External test (D01) | 66.7% | 1.0% | 0.2% | 0.325 | 0.622 |

Validation model comparison:

| Model | Validation AP | Validation ROC-AUC |
|---|---|---|
| Random Forest | 0.994 | 0.995 |
| Gradient Boosting (HGB) | 0.993 | 0.994 |
| Logistic Regression | 0.904 | 0.931 |
| Baseline A (shallow LR) | 0.721 | 0.823 |
| Baseline B (rule) | 0.646 | 0.759 |
| Dummy | 0.443 | 0.500 |
| Isolation Forest (benign only) | 0.502 | 0.645 |

**Findings**
* **Threshold drift.** The 1% false-positive target held on validation but the rate was 13.7% on 2020 pages (7,031 of 51,222 legitimate pages flagged). Recall was 80.0% (bootstrap 95% CI 79.7% to 80.3%).
* **Weak transfer.** On the external dataset the model caught 4 of 387 malicious pages (recall 1.0%); ROC-AUC 0.622.
* **Shortcut check.** A five-feature baseline (size, forms, password fields, inputs, iframes) scored AP 0.807 on 2020 against 0.895 for the full model, and 0.319 against 0.325 on the external set. The model adds a modest gain on 2020 and none on the external set.
* Max-F1 threshold on 2020: precision 85.4%, recall 89.9%, FPR 17.4%.

**Mitigation experiments (2020 pages not used for calibration or retraining, n = 99,334):**

| Strategy | Precision | Recall | FPR | Size-band FPR gap | Form TPR gap |
|---|---|---|---|---|---|
| S0 locked validation threshold | 87.0% | 80.0% | 13.6% | 0.275 | 0.619 |
| S1 per-band thresholds (validation) | 93.7% | 75.0% | 5.7% | 0.118 | 0.692 |
| S2 single threshold recalibrated on 2020 sample | 85.7% | 4.2% | 0.8% | 0.027 | 0.041 |
| S3 per-band thresholds recalibrated on 2020 sample | 97.4% | 19.5% | 0.6% | 0.009 | 0.151 |
| S4 retrained with 5,000 recent pages + recalibrated | 98.8% | 54.5% | 0.8% | 0.016 | 0.002 |

Recalibrating the threshold alone restores the false-positive rate but collapses recall; retraining with 5,000 recent labelled pages restores both and removes most of the form-based catch-rate gap. See the notebook (section 5.4) and the report.

Confusion matrices and curves are in `images/`.

## Ethical AI and Fairness Audit
The datasets contain no protected demographic attributes, so demographic fairness metrics cannot be computed. The audit compares **content-based proxy groups** (page-size band, pages with forms, pages with scripts) on true-positive rate, false-positive rate and flag rate. A gap in false-positive rate means legitimate publishers in that group are blocked more often. This is not a demographic fairness audit. On the 2020 test the true-positive-rate gap is 0.62 between pages with and without forms, and the false-positive-rate gap is 0.28 across page-size bands. On the external test all gaps are below 0.03, but the model catches almost nothing there, so those gaps say little. **Mitigation:** retraining with 5,000 recent labelled pages cut the form catch-rate gap to 0.002 and the size-band false-positive gap to 0.016; per-band thresholds set on validation reduced the size-band false-positive gap from 0.27 to 0.12 at a cost in recall.

## Limitations
* Domain gap: general-web training data, not DropRegion pages.
* Dataset age (about 2011 and 2018-2020) and unverified label provenance.
* Static analysis only; near-duplicate phishing kits may inflate scores.
* Shallow cues (page size, forms) are strong shortcuts; the shallow baseline already reaches AP 0.807 on 2020.
* Thresholds drift over time and need recalibration on current data; transfer to the external dataset failed.

## How to Reproduce
```bash
pip install -r requirements.txt
export PHISHING_DATA_ROOT=/path/to/folder/with/datasets     # see data/README.md
python src/build_manifest.py                                # builds data/manifest_clean.csv
jupyter notebook notebooks/01_phishing_html_detection.ipynb
# Quick check (about minutes): PHISHING_SAMPLE=300 jupyter notebook ...
```
Treat the downloaded files as untrusted: read them as text only, never open them in a browser.

## Local Demo (optional)
A small FastAPI app scores a pasted HTML page with the saved model and suggests a routing action (low risk: publish normally; medium: review queue; high: priority human review). It never auto-blocks, and the page is analysed as text only.

```bash
pip install fastapi uvicorn
python -m uvicorn src.app:app --port 8000    # from the repository root, then open http://127.0.0.1:8000
curl -X POST http://127.0.0.1:8000/score -H 'Content-Type: application/json' -d '{"html": "<html>...</html>"}'
```
Endpoints: `GET /` (paste-and-score page), `POST /score`, `GET /health`. This is a research demo trained on public benchmark data; the report explains why it must not be used for automatic blocking.

## Project Files
* `src/` source code (config, manifest builder, feature extraction, evaluation helpers, `app.py` demo API)
* `notebooks/` executed analysis notebook (outputs included)
* `data/` dataset notes, data dictionary
* `models/` saved model and `metrics.json`
* `reports/` final PDF report
* `images/` figures used in the report and decks

## Capstone Project
Submitted by **Elijo Mirasol** 

Postgraduate Diploma in Artificial Intelligence and Machine Learning
Asian Institute of Management

