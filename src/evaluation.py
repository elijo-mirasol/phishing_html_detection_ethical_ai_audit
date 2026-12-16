"""Metrics, threshold selection and proxy-group audit helpers."""
import numpy as np
import pandas as pd
from sklearn.metrics import (average_precision_score, confusion_matrix, precision_recall_curve,
                             roc_auc_score, roc_curve)


def threshold_max_f1(y, score) -> float:
    p, r, t = precision_recall_curve(y, score)
    f1 = 2 * p[:-1] * r[:-1] / np.clip(p[:-1] + r[:-1], 1e-12, None)
    return float(t[int(np.nanargmax(f1))])


def threshold_at_fpr(y, score, target_fpr=0.01) -> float:
    """Lowest threshold whose false-positive rate on `y` stays <= target (max recall at that FPR)."""
    fpr, tpr, thr = roc_curve(y, score)
    ok = np.where(fpr <= target_fpr)[0]
    return float(thr[ok[-1]]) if len(ok) else float(thr[0])


def report(y, score, thr) -> dict:
    y = np.asarray(y)
    pred = (np.asarray(score) >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    return {
        "threshold": float(thr), "n": int(len(y)), "n_malicious": int(y.sum()),
        "precision": prec, "recall": rec,
        "f1": 2 * prec * rec / max(prec + rec, 1e-12),
        "fpr": fp / max(fp + tn, 1), "flag_rate": float(pred.mean()),
        "ap": average_precision_score(y, score), "roc_auc": roc_auc_score(y, score),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }


def bootstrap_ci(y, score, thr, metric="recall", n=300, seed=42):
    rng = np.random.default_rng(seed)
    y, score = np.asarray(y), np.asarray(score)
    vals = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        if y[i].min() == y[i].max():
            continue
        vals.append(report(y[i], score[i], thr)[metric])
    return tuple(np.percentile(vals, [2.5, 97.5]))


def group_metrics(y, score, thr, groups) -> pd.DataFrame:
    """Per-group TPR / FPR / flag rate plus gaps. Groups are PROXY groups (page size band,
    has-password-field, ...): the datasets contain no protected demographic attributes."""
    df = pd.DataFrame({"y": np.asarray(y), "s": np.asarray(score), "g": np.asarray(groups)})
    rows = []
    for g, d in df.groupby("g", observed=True):
        r = report(d["y"], d["s"], thr) if d["y"].nunique() == 2 else None
        pred = (d["s"] >= thr).astype(int)
        neg, pos = d[d["y"] == 0], d[d["y"] == 1]
        rows.append({
            "group": g, "n": len(d), "n_malicious": int(d["y"].sum()),
            "TPR": float((pred[pos.index] == 1).mean()) if len(pos) else np.nan,
            "FPR": float((pred[neg.index] == 1).mean()) if len(neg) else np.nan,
            "flag_rate": float(pred.mean()),
        })
    out = pd.DataFrame(rows)
    if len(out) > 1:
        ref = out["flag_rate"].max()
        out["disparate_impact_vs_max_flag_rate"] = out["flag_rate"] / ref if ref else np.nan
    return out


def gaps(table: pd.DataFrame) -> dict:
    return {"TPR_gap": float(table["TPR"].max() - table["TPR"].min()),
            "FPR_gap": float(table["FPR"].max() - table["FPR"].min())}
