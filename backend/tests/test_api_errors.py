from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


class TestErrorEnvelope:
    def test_every_error_response_matches_the_envelope_shape(self) -> None:
        response = client.post("/api/v1/investigations", json={"url": "javascript:alert(1)"})

        body = response.json()
        assert set(body.keys()) == {"error"}
        assert set(body["error"].keys()) == {"code", "message"}
        assert isinstance(body["error"]["code"], str)
        assert isinstance(body["error"]["message"], str)

    def test_malformed_json_body_does_not_leak_a_traceback(self) -> None:
        response = client.post(
            "/api/v1/investigations", content=b"{not valid json", headers={"content-type": "application/json"}
        )

        assert response.status_code == 422
        body = response.json()
        assert "Traceback" not in response.text
        assert "error" in body

    def test_error_messages_never_contain_a_file_path(self) -> None:
        response = client.post("/api/v1/investigations", json={"url": ""})

        assert ".py" not in response.text
        assert "/home/" not in response.text
