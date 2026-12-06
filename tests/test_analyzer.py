from analyzer import analyze

def test_oom():
    row = analyze(['kernel: Out of memory: Killed process 123'])[0]
    assert row['severity'] == 'critical'
    assert row['category'] == 'Memory exhaustion'

def test_disk():
    assert analyze(['No space left on device'])[0]['category'] == 'Disk capacity exhaustion'

def test_empty():
    assert analyze(['  ']) == []

def test_model_output():
    row = analyze(['application health check passed'])[0]
    assert isinstance(row['anomaly'], bool)
    assert isinstance(row['anomaly_score'], float)

def test_auth():
    assert analyze(['Failed password for demo'])[0]['severity'] == 'warning'
