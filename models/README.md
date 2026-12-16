# models/

Saved model artefacts and the single source of truth for reported numbers.

* `best_model.joblib` the selected model, its feature list and the two locked thresholds
* `metrics.json` validation comparison, test results, thresholds and fairness gaps; the README, report and both decks must quote these numbers

If the model file exceeds 100 MB, reduce the number of trees or add it to `.gitignore` and document how to regenerate it.
