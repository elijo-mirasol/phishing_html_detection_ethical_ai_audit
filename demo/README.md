# demo/

## Overview
This folder contains demo videos showcasing the Phishing HTML Detection system across three testing scenarios.

## Demo Videos

### Demo 1 – Built-in Test Data
Demonstrates the detection workflow using the system's built-in test data.

### Demo 2 – Benign HTML
Demonstrates the analysis of legitimate HTML content to verify correct classification.

### Demo 3 – Malicious HTML
Demonstrates the detection of potentially malicious HTML content and phishing indicators.

---

## Local Demo

A lightweight FastAPI application that scores pasted HTML using the saved model and recommends a routing action based on the risk level.

| Risk Level | Recommended Action |
|---|---|
| Low | Publish normally |
| Medium | Send to review queue |
| High | Priority human review |

**Note:** The system does not automatically block content. HTML is analyzed as text only.

### Setup and Run

Install the required dependencies:

```bash
pip install fastapi uvicorn
```

Start the application from the repository root:

```bash
python -m uvicorn src.app:app --port 8000
```

Open the local application:

http://127.0.0.1:8000

### API Testing

You can also test the scoring endpoint using cURL:

```bash
curl -X POST http://127.0.0.1:8000/score \
-H 'Content-Type: application/json' \
-d '{"html": "<html>...</html>"}'
```

