"""Local ML anomaly detection and rule-based incident triage."""
import re
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import make_pipeline

NORMAL = [
    'sshd accepted publickey for lab user', 'systemd started scheduled job',
    'cron completed maintenance task', 'kernel network interface link up',
    'backup completed successfully', 'application health check passed',
    'systemd reached multi user target', 'package metadata refreshed',
    'network time synchronized', 'service started successfully',
    'filesystem mounted successfully', 'application request completed',
]
RULES = [
    (r'out of memory|oom.kill|oom killer', 'Memory exhaustion', 'critical', 'Inspect free -m, ps and kernel logs; review workload memory limits.'),
    (r'no space left|disk full|filesystem full', 'Disk capacity exhaustion', 'critical', 'Check df -h and df -i; investigate large files and log retention.'),
    (r'i/o error|buffer i/o|blk_update_request', 'Storage I/O failure', 'critical', 'Review kernel logs, storage paths and device health; escalate before changing disks.'),
    (r'failed password|authentication failure', 'Authentication failure', 'warning', 'Review SSH authentication logs and source addresses; assess repeated failures.'),
    (r'connection timed out|connection refused|network unreachable', 'Connectivity failure', 'warning', 'Check ss, routing, DNS and upstream service availability.'),
    (r'service failed|failed to start|segfault', 'Service failure', 'warning', 'Inspect systemctl status and journalctl for the affected service.'),
]

def analyze(lines):
    lines = [line.strip() for line in lines if line.strip()][:5000]
    if not lines:
        return []
    # Fit on the synthetic normal baseline, never on the uploaded incident logs.
    # Character n-grams tolerate unfamiliar Linux message tokens.
    model = make_pipeline(TfidfVectorizer(analyzer='char', ngram_range=(2, 4), max_features=4000), IsolationForest(n_estimators=100, contamination=0.1, random_state=42))
    model.fit(NORMAL)
    scores = model.decision_function(lines)
    predictions = model.predict(lines)
    results = []
    for line, score, prediction in zip(lines, scores, predictions):
        category, severity, action = 'No known incident', 'info', 'Review in context if unexpected.'
        for pattern, cat, sev, recommendation in RULES:
            if re.search(pattern, line, re.I):
                category, severity, action = cat, sev, recommendation
                break
        if severity == 'info' and prediction == -1:
            category, severity, action = 'Unusual log pattern', 'warning', 'Correlate with metrics and surrounding logs; model flag is not a diagnosis.'
        results.append(dict(log=line, severity=severity, category=category, anomaly=bool(prediction == -1), anomaly_score=round(float(-score), 4), recommendation=action))
    return results
