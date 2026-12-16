"""Local demo API: score a pasted HTML page with the saved model.

Run (from the repository root):
    pip install fastapi uvicorn
    python -m uvicorn src.app:app --port 8000
Then open http://127.0.0.1:8000 or POST JSON {"html": "<html>..."} to /score.

Safety: the page is analysed as TEXT only (regular expressions). It is never rendered,
executed or fetched, and the demo page shows results with textContent, not innerHTML.
This is a research demo trained on public benchmark data. It is NOT a production control
and must not be used for automatic blocking (see the report for the drift findings).
"""
import sys
from pathlib import Path

import joblib
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config as cfg                      # noqa: E402
from features import add_engineered, extract  # noqa: E402

MAX_BYTES = 2_000_000
ARTIFACT = joblib.load(cfg.MODELS_DIR / "best_model.joblib")
MODEL, FEATURES = ARTIFACT["model"], ARTIFACT["features"]
THR_REVIEW, THR_PRIORITY = ARTIFACT["threshold_f1"], ARTIFACT["threshold_fpr"]

app = FastAPI(title="Phishing HTML risk scorer (research demo)", version="1.0")


class Page(BaseModel):
    html: str


def score_html(html: str) -> dict:
    data = html.encode("utf-8", errors="replace")
    if len(data) < 200:
        raise HTTPException(422, "Page is shorter than 200 bytes; the model was trained on pages of at least 200 bytes.")
    if len(data) > MAX_BYTES:
        raise HTTPException(413, f"Page larger than {MAX_BYTES:,} bytes.")
    row = add_engineered(pd.DataFrame([extract(data)]))
    risk = float(MODEL.predict_proba(row[FEATURES])[:, 1][0])
    if risk >= THR_PRIORITY:
        action, note = "priority_human_review", "High risk: send to a trained reviewer first."
    elif risk >= THR_REVIEW:
        action, note = "human_review_queue", "Medium risk: add to the review queue."
    else:
        action, note = "publish_normally", "Low risk: no extra action (existing scanning still applies)."
    shown = ["size_bytes", "n_form", "n_password", "n_input", "n_script", "n_links_external", "n_iframe"]
    return {
        "risk_score": round(risk, 4), "suggested_action": action, "note": note,
        "thresholds": {"review": round(THR_REVIEW, 4), "priority_review": round(THR_PRIORITY, 4)},
        "key_features": {k: float(row[k].iloc[0]) for k in shown},
        "caveat": ("Research demo trained on 2018-2019 public pages. On 2020 pages the same threshold flagged about 14% of "
                   "legitimate pages, so treat scores as a review hint, never as an automatic block."),
    }


@app.get("/health")
def health():
    return {"status": "ok", "model": type(MODEL).__name__, "n_features": len(FEATURES)}


@app.post("/score")
def score(page: Page):
    return score_html(page.html)


PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Phishing HTML risk scorer (research demo)</title>
<style>
:root{--ink:#151a22;--mute:#5f6b7a;--line:#d5dbe3;--mist:#eef1f5;--safe:#17a398;--amber:#e8a200;--alert:#e4572e}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;color:var(--ink);background:#fff}
header{background:var(--ink);color:#fff;padding:1.6rem 1rem}header div,main{max-width:860px;margin:0 auto}
h1{margin:0 0 .25rem;font:700 1.55rem Georgia,serif}header p{margin:0;color:#c9d1dc}
main{padding:1.2rem 1rem 3rem}label{font-weight:600;font-size:.85rem;color:var(--mute);letter-spacing:.04em}
textarea{width:100%;height:200px;margin-top:.4rem;padding:.7rem;border:1px solid var(--line);border-radius:8px;font:13px/1.4 ui-monospace,Menlo,monospace}
.row{display:flex;gap:.6rem;flex-wrap:wrap;margin:.7rem 0}
button{border:1px solid var(--line);background:#fff;color:var(--ink);padding:.55rem 1rem;border-radius:8px;font:600 .9rem inherit;cursor:pointer}
button.primary{background:var(--alert);border-color:var(--alert);color:#fff}button:hover{filter:brightness(.96)}
#res{display:none;margin-top:1rem;border:1px solid var(--line);border-radius:12px;padding:1.2rem;background:var(--mist)}
.top{display:flex;align-items:center;gap:1.2rem;flex-wrap:wrap}.score{font:700 3rem Georgia,serif;line-height:1}
.badge{display:inline-block;padding:.3rem .8rem;border-radius:999px;color:#fff;font-weight:700;font-size:.85rem}
.gauge{position:relative;height:14px;border-radius:7px;margin:1.4rem 0 .4rem;
  background:linear-gradient(90deg,var(--safe) 0,var(--safe) 46%,var(--amber) 46%,var(--amber) 76%,var(--alert) 76%,var(--alert) 100%)}
.pin{position:absolute;top:-6px;width:4px;height:26px;background:var(--ink);border-radius:2px;transform:translateX(-2px)}
.scale{display:flex;justify-content:space-between;font-size:.75rem;color:var(--mute)}
table{border-collapse:collapse;margin-top:1rem;width:100%;background:#fff}td{border:1px solid var(--line);padding:.35rem .6rem}
td:first-child{color:var(--mute);width:60%}.cav{margin-top:1rem;font-size:.85rem;color:var(--mute);border-left:3px solid var(--amber);padding-left:.7rem}
.err{color:var(--alert);font-weight:600}
</style>
<header><div><h1>Phishing HTML risk scorer</h1><p>Research demo: paste a page's HTML and get a review-priority hint. Pages are analysed as text only, never rendered or run.</p></div></header>
<main>
<label for="h">PAGE HTML</label>
<textarea id="h" placeholder="Paste HTML here, or load a sample below"></textarea>
<div class="row"><button class="primary" id="go">Score page</button><button id="s1">Load login-style sample</button><button id="s2">Load content-page sample</button></div>
<div id="res"></div>
</main>
<script>
const SAMPLES = {
 s1: `<html><head><title>Account verification</title></head><body>
<form action="http://example.invalid/collect" method="post">
<input name="email"><input type="password" name="pw"><input type="submit" value="Sign in">
</form><!-- padding so the page is long enough to be scored: ................................................................ -->
</body></html>`,
 s2: `<html><head><title>Study notes: photosynthesis</title><script>var n = 1;${'<'}/script></head><body>` +
     `<h2>Lesson</h2><p>Plants convert light into chemical energy. <a href="/notes/2">Next page</a></p>`.repeat(30) + `</body></html>`
};
const $ = (id) => document.getElementById(id);
$('s1').onclick = () => { $('h').value = SAMPLES.s1; };
$('s2').onclick = () => { $('h').value = SAMPLES.s2; };
const COLORS = {priority_human_review: ['var(--alert)', 'Priority human review'], human_review_queue: ['var(--amber)', 'Review queue'], publish_normally: ['var(--safe)', 'Publish normally']};
function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
$('go').onclick = async () => {
  const res = $('res'); res.style.display = 'block'; res.replaceChildren(el('p', 'Scoring...'));
  const r = await fetch('/score', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({html: $('h').value})});
  const d = await r.json();
  if (!r.ok) { res.replaceChildren(el('p', d.detail || 'Error', 'err')); return; }
  const [color, label] = COLORS[d.suggested_action];
  const top = el('div', undefined, 'top'); top.append(el('div', d.risk_score.toFixed(2), 'score'));
  const b = el('span', label, 'badge'); b.style.background = color; top.append(b);
  const g = el('div', undefined, 'gauge'); const pin = el('div', undefined, 'pin'); pin.style.left = (d.risk_score * 100) + '%'; g.append(pin);
  const sc = el('div', undefined, 'scale'); sc.append(el('span', '0 low risk'), el('span', 'review ' + d.thresholds.review.toFixed(2)), el('span', 'priority ' + d.thresholds.priority_review.toFixed(2)), el('span', '1 high risk'));
  const t = document.createElement('table');
  for (const [k, v] of Object.entries(d.key_features)) { const tr = t.insertRow(); tr.insertCell().textContent = k; tr.insertCell().textContent = v; }
  res.replaceChildren(top, el('p', d.note), g, sc, t, el('p', d.caveat, 'cav'));
};
</script></html>"""


@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE
