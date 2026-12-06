# AIOps Incident Analyzer

A personal DevOps portfolio lab by Naresh Kurumu. Combines local machine learning and explainable rule-based Linux incident triage. No API key or external LLM required.

## Architecture
```mermaid
flowchart LR
 A[Sanitized Linux logs] --> B[TF-IDF character features]
 B --> C[Isolation Forest]
 A --> D[Incident rules]
 C --> E[Streamlit dashboard]
 D --> E
```

## Run locally
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
streamlit run app.py
```

## Docker
```bash
docker build -t aiops-incident-analyzer .
docker run --rm -p 127.0.0.1:8501:8501 aiops-incident-analyzer
```
Open http://localhost:8501. Sample synthetic logs load automatically. Upload sanitized text only.

## How it works
A TF-IDF character n-gram vectorizer and Isolation Forest fit a tiny synthetic normal-log baseline. The anomaly score is the negative decision function, not a probability or confidence score. Pattern rules separately label known incidents and provide read-only investigation suggestions. Unknown anomalous entries are warnings, not diagnoses. The dashboard is local; it does not execute remediation or call an external AI service.

## CI and limitations
GitHub Actions runs unit tests and builds the Docker image. The model has not been validated against real operational logs and can produce false positives and false negatives. The synthetic baseline is for demonstration only. No live monitoring, verified RCA, production security hardening, authentication or automated remediation is included. Keep the service local and never upload bank logs, credentials or personal data. Dependencies are version-ranged, not fully locked. Future work: labeled evaluation, richer baseline, metrics correlation and secure deployment.
