from fastapi.testclient import TestClient

from app.main import DEFAULT_POLICY, app, counts

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_policy_round_trip():
    response = client.get("/api/policy")
    assert response.status_code == 200
    assert "content" in response.json()


def test_default_policy_includes_current_rag_rules():
    for rule_id in (
        "AISG-RAG-UNSAFE-DESERIALIZATION",
        "AISG-RAG-UNSCOPED-RETRIEVAL",
        "AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT",
        "AISG-RAG-REMOTE-CODE-EXECUTION",
        "AISG-PYTHON-DANGEROUS-EXEC",
    ):
        assert rule_id in DEFAULT_POLICY


def test_counts_supports_all_severity_levels():
    result = counts([
        {"severity": "critical"},
        {"severity": "high"},
        {"severity": "high"},
        {"severity": "medium"},
        {"severity": "low"},
        {"severity": "informational"},
    ])
    assert result == {
        "total": 6,
        "critical": 1,
        "high": 2,
        "medium": 1,
        "low": 1,
    }
