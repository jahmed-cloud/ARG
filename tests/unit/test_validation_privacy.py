from fastapi.testclient import TestClient


def test_incomplete_login_does_not_echo_password(monkeypatch):
    from backend.main import app

    from backend.api.dependencies.database import get_db

    monkeypatch.setitem(app.dependency_overrides, get_db, lambda: None)
    response = TestClient(app).post("/api/v1/auth/login", json={"password": "private-test-value"})
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "username"]
    assert "private-test-value" not in response.text
