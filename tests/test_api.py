"""API integration tests for NetWatch FastAPI inference service."""

from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["model_loaded"] is True
    assert data["feature_count"] == 28


def test_predict_safe_url():
    response = client.post("/api/v1/predict", json={"url": "https://github.com/dilmurodmuxsinjonov/NetWatch"})
    assert response.status_code == 200
    data = response.json()
    assert data["is_phishing"] is False
    assert data["risk_level"] == "safe"
    assert data["risk_score"] < 0.45


def test_predict_phishing_url():
    response = client.post(
        "/api/v1/predict",
        json={"url": "http://paypal-secure-login.verify-account.xyz/update/confirm?id=9921"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["is_phishing"] is True
    assert data["risk_level"] == "phishing"
    assert data["risk_score"] >= 0.70
    assert len(data["reasons"]) >= 2
    assert "uz" in data["reasons"][0] and "en" in data["reasons"][0]


def test_predict_batch_endpoint():
    response = client.post(
        "/api/v1/predict/batch",
        json={
            "urls": [
                "https://www.wikipedia.org/wiki/Machine_learning",
                "http://198.51.100.12/apple-id-verify/login",
            ]
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 2
    assert data[0]["risk_level"] == "safe"
    assert data[1]["risk_level"] == "phishing"
