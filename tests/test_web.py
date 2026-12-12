"""Integration tests for the Flask upload dashboard."""

from io import BytesIO

import pytest

from web.app import app


@pytest.fixture()
def client():
    """Return an isolated Flask test client."""
    app.config.update(TESTING=True)
    with app.test_client() as test_client:
        yield test_client


def test_index_renders_dashboard(client):
    response = client.get("/")

    assert response.status_code == 200
    assert b"LLM-SAST" in response.data


def test_scan_rejects_missing_files(client):
    response = client.post("/api/scan", data={})

    assert response.status_code == 400
    assert "Paste Python code" in response.get_json()["error"]


def test_scan_rejects_non_python_files(client):
    response = client.post(
        "/api/scan",
        data={"files": (BytesIO(b"not python"), "notes.txt")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "No Python" in response.get_json()["error"]


def test_scan_rejects_duplicate_basenames(client):
    response = client.post(
        "/api/scan",
        data={"files": [
            (BytesIO(b"import openai"), "a/scanner.py"),
            (BytesIO(b"import anthropic"), "b/scanner.py"),
        ]},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "unique file names" in response.get_json()["error"]


def test_scan_returns_security_finding(client):
    source = b'''from openai import OpenAI\nclient = OpenAI(api_key="sk-abcdefghijklmnopqrstuvwx")\n'''
    response = client.post(
        "/api/scan",
        data={"files": (BytesIO(source), "app.PY")},
        content_type="multipart/form-data",
    )

    payload = response.get_json()
    assert response.status_code == 200
    assert payload["success"] is True
    assert payload["scan_metadata"]["files_scanned"] == 1
    assert payload["scan_metadata"]["total_findings"] >= 1
    assert payload["uploaded_files"] == ["app.PY"]
    assert payload["scan_metadata"]["owasp_edition"] == 2026
    assert "LLM02:2026 Sensitive Information Disclosure" in payload["owasp_breakdown"]
    finding = payload["findings_by_file"]["app.PY"][0]
    assert finding["owasp_category_2025"].startswith("LLM02:2025")


def test_scan_accepts_pasted_code(client):
    source = 'from openai import OpenAI\nclient = OpenAI(api_key="sk-abcdefghijklmnopqrstuvwx")\n'
    response = client.post("/api/scan", data={"code": source})

    payload = response.get_json()
    assert response.status_code == 200
    assert payload["scan_metadata"]["files_scanned"] == 1
    assert payload["scan_metadata"]["total_findings"] >= 1
    assert payload["uploaded_files"] == ["pasted_code.py"]
