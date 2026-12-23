from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_policy_round_trip():
    response = client.get("/api/policy")
    assert response.status_code == 200
    assert "content" in response.json()
