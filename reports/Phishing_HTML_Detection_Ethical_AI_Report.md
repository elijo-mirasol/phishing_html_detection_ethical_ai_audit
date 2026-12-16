---
title: "Phishing and Malicious Web-Page Detection from HTML, with an Ethical AI Audit"
subtitle: "Capstone report: Cybersecurity track, case platform DropRegion (dropregion.com)"
---

# 1. Executive summary

This project builds a machine-learning risk scorer that flags phishing and malicious HTML pages before they are published on a platform where anyone can post interactive web pages. It uses only public Kaggle data (no DropRegion data and no synthetic data): 160,979 unique, de-duplicated pages after cleaning.

**What worked.** A Random Forest on 20 static features reached average precision (AP) 0.994 on validation data (2018 to 2019), well above a five-feature shallow baseline (0.721) and a signature-style rule (0.646).

**What did not hold up.** The threshold chosen on validation to keep false positives at 1% flagged 13.7% of legitimate pages in the 2020 test set, while still catching 80.0% of malicious pages. On an independent dataset from a different era the model caught only 4 of 387 malicious pages. A five-feature baseline scored AP 0.807 on 2020 against 0.895 for the full model, so part of the signal comes from shallow cues (page size, forms, password fields).

**What fixed it.** Recalibrating the threshold alone restored the false-positive rate (0.8%) but collapsed recall to 4.2%. Retraining the model with only 5,000 recent labelled pages gave a 0.8% false-positive rate, 54.5% recall and 98.8% precision on the remaining 2020 pages, and removed most of the form-based catch-rate gap (0.617 to 0.002).

**Recommendation.** Do not automate blocking from this benchmark model. Run a controlled, human-reviewed pilot (shadow mode, then assisted review) after retraining on a few thousand labelled pages from the platform itself, and monitor drift. No ROI claim is made, because the platform's cost inputs are unknown.

# 2. Problem framing

DropRegion lets users publish single-file HTML, CSS and JavaScript pages at public links. Allowing user-written JavaScript is central to the product, which also makes it a possible host for phishing pages. Pattern-based scanning catches known signatures but is weaker against new or obfuscated pages.

* **Task:** supervised binary classification. Target 0 = benign page, 1 = malicious or phishing page.
* **Objective:** catch malicious pages while keeping false alarms on legitimate creators low.
* **Error costs:** a false negative publishes a harmful page (visitor harm, takedown effort, brand and legal exposure). A false positive blocks a legitimate creator (support load, review workload, creator churn).
* **Metrics:** average precision (PR-AUC), recall at a fixed false-positive rate (FPR 1% or less), precision, F1 and ROC-AUC. Accuracy is secondary because it hides the threshold trade-off.
* **Business KPIs:** false alerts per 1,000 legitimate pages, threats caught per 1,000 malicious pages, reviewer time per 1,000 pages, and creator appeals and overturn rate. The benchmark can estimate the first two; the others need platform data.
* **Extension:** an Isolation Forest trained on benign pages only, as an anomaly-detection comparison.

# 3. Data overview

Two public Kaggle datasets of raw HTML were used: [Phishing_dataset](https://www.kaggle.com/datasets/asifejazitu/phishing-dataset) and [Phishing Site HTML Content](https://www.kaggle.com/datasets/zackyzac/phishing-site-html-content). The raw files contain live malicious HTML, so they are not stored in the repository; they were read as text only and never opened in a browser.

| Dataset | Origin | Raw files |
|---|---|---|
| D02: Phishing_dataset | Phishing pages from PhishTank-confirmed URLs and benign pages from top-site crawls, 2018 to 2020 | 381,837 |
| D01: Phishing Site HTML Content | Genuine and phishing pages, about 2011 | 1,877 |

**Vetting and cleaning.** Of 383,714 files scanned, 166,999 were exact duplicates, 48,135 files (928 distinct contents) appeared under both labels, 5,498 had no HTML markers and 2,103 were under 200 bytes. Keeping one copy per content hash left **160,979 unique files**. D02 and D01 share essentially no content, so D01 is a valid independent test set.

**Splits** are assigned by content hash, never by file, so duplicates cannot leak between sets.

| Split | Source | Benign | Malicious | Total |
|---|---|---|---|---|
| Train | D02 2018 to 2019 (85%) | 23,628 | 18,888 | 42,516 |
| Validation | D02 2018 to 2019 (15%) | 4,217 | 3,356 | 7,573 |
| Temporal test | D02 2020 | 51,222 | 58,112 | 109,334 |
| External test | D01 | 1,169 | 387 | 1,556 |

The data dictionary (manifest columns and every extracted feature, with type, unit and allowed values) is in Appendix A and in `data/data_dictionary.csv`.

# 4. Preprocessing, EDA and features

**Data quality.** After cleaning there are no duplicate content hashes. The only missing values are the collection year for D01, which has no year by design. Heavy-tailed variables (page size, script length) are kept, because extreme values are themselves informative, and handled with log transforms.

**EDA findings.** Malicious pages are much shorter and more form-heavy than benign ones. The median page size is 9.3 KB for malicious pages against 41.6 KB for benign pages, and the median malicious page has one password field against none for benign pages. These are strong shortcut cues, which is why shallow baselines are included.

![EDA: shortcut cues (page size, password fields, obfuscation).](../images/eda_shortcut_cues.png){width=95%}

**Feature engineering.** 23 static features were extracted by text parsing (structure, script and obfuscation indicators, links), and six were engineered (log size, script share, has-password, form-with-password, obfuscation score and its log).

**Feature selection.** Mutual information and random-forest importance were compared. The 20 features with the highest random-forest importance were kept; the strongest were the number of tags, external links, script blocks and password fields. The selection step also guards against overfitting by dropping weak, redundant features (for example raw script length next to its log transform). **PCA** was used for inspection: 22 components were needed for 95% of the variance, so the features are not highly redundant and PCA was not used for modelling.

# 5. Models and evaluation protocol

Candidates: a dummy classifier, Baseline A (logistic regression on five shallow features: size, forms, password fields, inputs, iframes), Baseline B (a signature-style rule: form with a password field), logistic regression, random forest and gradient boosting. All were trained on the training split. **The model and the threshold were chosen on validation only; each test set was scored once.** Two thresholds were set on validation: one that maximises F1 (0.462) and one that gives recall at an FPR of 1% or less (0.762).

**Tuning.** Random Forest and gradient boosting were tuned with a randomised search of 10 configurations each (plus the default setting), fitted on the training split and scored by validation AP only; all 22 trials are in `models/tuning_results.csv`. Tuning changed little: the best Random Forest reached validation AP 0.9939 against 0.9937 for the default, and the best gradient boosting 0.9927 against 0.9916. The validation task is close to saturated, so the real risk lies in drift rather than model capacity. Class imbalance (about 55% benign in training) is handled with balanced class weights and by reporting AP and recall at a fixed false-positive rate.

| Model | Validation AP | Validation ROC-AUC |
|---|---|---|
| Random Forest (tuned, selected) | 0.994 | 0.995 |
| Gradient Boosting (tuned) | 0.993 | 0.994 |
| Logistic Regression | 0.904 | 0.931 |
| Baseline A (shallow logistic regression) | 0.721 | 0.823 |
| Baseline B (rule) | 0.646 | 0.759 |
| Isolation Forest (benign only) | 0.502 | 0.645 |
| Dummy | 0.443 | 0.500 |

The benign-only anomaly detector is weak (AP 0.50), so supervised learning is clearly better here.

# 6. Results

| Test set (locked FPR 1% threshold) | Precision | Recall | FPR | AP | ROC-AUC |
|---|---|---|---|---|---|
| Validation (D02 2018 to 2019) | 98.7% | 90.9% | 1.0% | 0.994 | 0.995 |
| Temporal test (D02 2020) | 86.9% | 80.0% | 13.7% | 0.895 | 0.928 |
| External test (D01) | 66.7% | 1.0% | 0.2% | 0.325 | 0.622 |

**Confusion matrices at the locked threshold.** On the 2020 test: 44,191 true negatives, 7,031 false positives, 11,598 false negatives and 46,514 true positives. On the external test: 1,167 true negatives, 2 false positives, 383 false negatives and 4 true positives. The bootstrap 95% interval for 2020 recall is 79.7% to 80.3%. At the max-F1 threshold, the 2020 test gives precision 85.5%, recall 89.9% and FPR 17.4%.

![Evaluation: confusion matrices and precision-recall curves.](../images/evaluation.png){width=100%}

**Interpretation.**

1. **Threshold drift.** The model ranks pages well on later data (ROC-AUC 0.928), but the validation threshold no longer controls false positives. The benign pages in 2020 look different from those in 2018 and 2019 (the median benign page size changes by year). The gap between validation AP (0.994) and 2020 AP (0.895) shows that the model fits the 2018 to 2019 pages better than it generalises to later ones: a distribution shift, not leakage.
2. **Weak transfer.** On the older external dataset the model is close to useless (ROC-AUC 0.622, recall 1.0%).
3. **Shortcut check.** The five-feature baseline scored AP 0.807 on the 2020 test against 0.895 for the full model, and 0.319 against 0.325 on the external set. The full model therefore adds a modest gain on 2020 and no measurable gain on external data. Much of the apparent performance comes from page size and form cues.

# 7. Explainability

Permutation importance on validation data (drop in AP when a feature is shuffled) ranks the number of tags, external links, script blocks and password fields highest. This agrees with the EDA and with the shortcut finding: the model relies on page structure and form cues more than on subtle script content. A SHAP summary (below) shows the direction of each effect: password fields push a page towards "malicious", while pages with many tags, external links, script blocks and high obfuscation scores are pushed towards "benign". In other words, the model largely learns that short pages with login forms look malicious, which is the shortcut the fairness audit exposes.

![Permutation importance.](../images/permutation_importance.png){width=75%}

![SHAP summary (validation sample).](../images/shap_summary.png){width=70%}

# 8. Ethical AI and bias audit

The datasets contain no protected demographic attributes (such as age, gender or region), so **demographic fairness metrics cannot be computed**. The audit therefore compares **content-based proxy groups**: page-size band (cut points from training data), pages with and without forms, and pages with and without scripts. A gap in false-positive rate means legitimate publishers in that group are blocked more often. This is not an audit of people.

| Test | Group | TPR gap | FPR gap |
|---|---|---|---|
| 2020 | Page-size band | 0.239 | 0.277 |
| 2020 | Has form | 0.617 | 0.190 |
| 2020 | Has script | 0.201 | 0.182 |
| External | Page-size band | 0.019 | 0.003 |
| External | Has form | 0.005 | 0.003 |
| External | Has script | 0.000 | 0.002 |

On the 2020 test the model catches malicious pages 62 percentage points less often when they have no form, and its false-positive rate differs by 28 percentage points across size bands. The groups behind the gaps: legitimate small pages are flagged about 28% of the time against 0.4% for large pages, legitimate pages with no script 30.8% against 12.6% with scripts, and legitimate pages with a form 19.9% against 0.9% without. Simple, short and form-based legitimate pages therefore carry most of the false-positive burden. These gaps are large and match the shortcut cues. The external gaps are tiny only because the model detects almost nothing there.

**Mitigation experiments.** Four mitigations were tested on the 2020 data. Thresholds and training data were taken from separate pages (5,000 calibration pages and 5,000 retraining pages), and every strategy was scored on the same 99,334 remaining 2020 pages.

| Strategy | Precision | Recall | FPR | Size-band FPR gap | Form TPR gap |
|---|---|---|---|---|---|
| S0 locked validation threshold | 87.0% | 79.9% | 13.6% | 0.275 | 0.619 |
| S1 per-size-band thresholds (validation) | 93.7% | 75.0% | 5.7% | 0.118 | 0.692 |
| S2 threshold recalibrated on 5,000 recent pages | 85.7% | 4.2% | 0.8% | 0.027 | 0.041 |
| S3 per-band thresholds recalibrated on recent pages | 97.4% | 19.5% | 0.6% | 0.009 | 0.151 |
| S4 retrained with 5,000 recent pages, recalibrated | 98.8% | 54.5% | 0.8% | 0.016 | 0.002 |

Per-group thresholds (S1) cut the size-band false-positive gap from 0.275 to 0.118 at a modest cost in recall, but they do not fix the form gap. Recalibrating the threshold alone (S2, S3) restores the 1% false-positive target but leaves almost no recall, because the old model's scores on 2020 pages overlap too much: the model itself is out of date. **Retraining with a few thousand recent labelled pages (S4) is the strongest mitigation**: it meets the false-positive target, keeps over half of the threats, and removes the form catch-rate gap (0.002). It is also feasible for a platform, since 5,000 labelled pages is a small review effort. S3 shows the risk of mitigations applied blindly: its size-band catch-rate gap rises to 0.76.

**What can and cannot be concluded.** We can say which kinds of legitimate pages are flagged more often. We cannot say anything about demographic groups, creator outcomes or appeals, and we make no equalised-odds or disparate-impact claim about people.

**Other ethical considerations.** Labels come from PhishTank and top-site crawls and were not independently verified. Pages may contain third-party personal information, so no page content is reproduced here. Automatic blocking on this model would impose unequal costs on creators of simple or form-heavy legitimate pages, so a human reviewer, a creator appeal path and an audit log are required.

# 9. Business interpretation and pilot

The business deck translates these results into operations. At the locked threshold on the 2020 test set, about 137 of every 1,000 legitimate pages would be flagged and about 800 of every 1,000 malicious pages caught. The test set is 53% malicious, so alert volumes on a real platform would be lower.

**ROI framework (no claim made):** net value = threats caught x avoided harm per threat, minus false alerts x cost per false alert, minus implementation, operation and review cost. The benchmark contains no currency or loss figures, so the platform's own inputs are needed.

**Recommended pilot:** (1) retrain with a few thousand labelled platform pages and set the threshold on a held-out sample (the S4 experiment above); (2) shadow mode for 1 to 2 weeks, scoring new pages without changing any outcome; (3) assisted review for 2 to 4 weeks, routing flagged pages to reviewers and recording decisions, review time and creator impact; (4) a gate review of thresholds, economics, stability and fairness. Track precision, recall, alerts per 1,000 pages, review time, false blocks, appeals and drift.

# 10. Limitations and data risks

**Imbalance, leakage and overfitting.** *Imbalance:* about 55% of training pages are benign (malicious share: 44% in training, 53% in the 2020 test, 25% in the external test), handled with class weights and threshold-based metrics, because accuracy moves with the class mix; the 2020 test set is 53% malicious, far above a real platform's rate, so alert volumes will differ. *Leakage:* exact duplicates and pages carrying both labels were removed and splits were made by content hash, but near-duplicate phishing kits may still sit across splits and inflate scores. *Overfitting and drift:* validation AP of 0.994 falls to 0.895 on 2020 pages and 0.325 on the external set, so validation scores overstate real-world performance.


* **Domain gap:** training pages come from the general web, not DropRegion pages, so performance on real platform content is unverified.
* **Dataset age:** about 2011 and 2018 to 2020; newer frameworks and obfuscation are under-represented.
* **Label provenance** is unverified, and near-duplicate phishing kits (same kit, minor edits) may remain and inflate scores.
* **Static analysis only:** behaviour that appears at run time is not observed.
* **Drift and transfer:** the threshold did not hold on 2020 data and the model failed on the external set.
* **Adversarial robustness** is not tested.
* Statements about DropRegion come from its public documentation, not from direct inspection of its security architecture.

# 11. Next steps

Retrain on a rolling window of recent labelled pages (the S4 mitigation) and monitor drift; split by phishing kit to remove near-duplicate leakage; add text-content features or embeddings; calibrate scores and monitor drift; pilot with human review on the platform's own pages.

# 12. Reproducibility and GenAI disclosure

The repository contains the source (`src/`), the executed notebook (`notebooks/`), the data dictionary (`data/`), the saved model and `metrics.json` (`models/`) and the figures (`images/`). All numbers in this report, the README and both decks come from `models/metrics.json`, written by the executed notebook. Random seed 42. A local FastAPI demo (`src/app.py`) scores a pasted page with the saved model and suggests one of three routings (publish normally, review queue or priority human review); it analyses pages as text only and never blocks automatically. To reproduce, set `PHISHING_DATA_ROOT` to the downloaded datasets and run `src/build_manifest.py`, then the notebook; see the README.

Generative AI (Claude, by Anthropic) was used as an assistant for dataset vetting scripts, code drafting, notebook generation, slide generation and editing of this report. The student chose the project and datasets, reviewed the results and is responsible for the content. The public Kaggle files were processed locally, and no private platform data was used.

# Appendix A: Data dictionary

| Variable | Type | Unit | Allowed values | Description |
|---|---|---|---|---|
| dataset | str | - | d01 / d02 | Source dataset |
| label | str | - | benign / malicious | Original class label |
| target | int | - | 0 / 1 | Model target (1 = malicious) |
| year | str | year | 2018-2020 (d02 only) | Collection year |
| split | str | - | train / val / test_2020 / external_test | Evaluation split (by content hash) |
| file | str | - | relative path | HTML file location under the data root |
| size | int | bytes | \>=200 | File size |
| md5 | str | - | 32 hex | Content hash used for de-duplication and splitting |
| utf8 | int | - | 0 / 1 | 1 if the file decodes as UTF-8 |
| size_bytes | int | bytes | \>=200 | Raw file size |
| n_tags | int | count | \>=0 | Number of opening HTML tags |
| n_script | int | count | \>=0 | Number of \<script\> blocks |
| n_script_external | int | count | \>=0 | \<script\> blocks with a src attribute |
| script_chars | int | chars | \>=0 | Total characters inside inline scripts |
| script_entropy | float | bits/char | 0-8 | Shannon entropy of inline script text (obfuscation cue) |
| script_nonalnum_ratio | float | ratio | 0-1 | Share of non-alphanumeric characters in scripts |
| n_form | int | count | \>=0 | Number of \<form\> elements |
| n_form_external_action | int | count | \>=0 | Forms whose action points to an absolute URL |
| n_input | int | count | \>=0 | Number of \<input\> elements |
| n_password | int | count | \>=0 | Inputs of type password |
| n_hidden_input | int | count | \>=0 | Inputs of type hidden |
| n_iframe | int | count | \>=0 | Number of \<iframe\> elements |
| n_links_external | int | count | \>=0 | href/src attributes pointing to absolute URLs |
| n_meta_refresh | int | count | \>=0 | Meta refresh redirects |
| n_eval | int | count | \>=0 | Occurrences of eval( / Function( |
| n_unescape_atob | int | count | \>=0 | Occurrences of unescape( / atob( |
| n_charcode | int | count | \>=0 | Occurrences of fromCharCode |
| n_doc_write | int | count | \>=0 | Occurrences of document.write( |
| n_location_assign | int | count | \>=0 | Occurrences of window/document .location assignments |
| n_hex_escape | int | count | \>=0 | Hex/unicode escape sequences (\x41, \u0041) |
| title_len | int | chars | \>=0 | Length of \<title\> |
| text_len | int | chars | \>=0 | Length of visible text |
| link_density | float | ratio | \>=0 | External links per 1000 characters of text |
