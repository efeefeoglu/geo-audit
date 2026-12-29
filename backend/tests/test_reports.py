import asyncio

from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.reports import report_store


def test_mcp(monkeypatch, tmp_path):
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.setattr(settings, "report_dir", str(tmp_path))
    monkeypatch.setattr(settings, "redis_rest_url", "")
    monkeypatch.setattr(settings, "redis_rest_token", "")
    monkeypatch.setattr(settings, "mcp_api_key", "")
    client = TestClient(app)
    assert client.post("/api/mcp").status_code == 503
    monkeypatch.setattr(settings, "mcp_api_key", "test")
    assert client.post("/api/mcp").status_code == 401
    client.headers.update({"Authorization": "Bearer test", "Accept": "application/json, text/event-stream"})

    def rpc(method, **params):
        response = client.post("/api/mcp", json=dict(jsonrpc="2.0", id=1, method=method, params=params))
        return response.json()["result"]

    assert rpc("tools/list")["tools"][0]["name"] == "get_report"
    asyncio.run(report_store("Example.com", '{"schema": {"score": 12}}'))
    result = rpc("tools/call", name="get_report", arguments={"domain": "example.com."})
    assert result["structuredContent"] == {"schema": {"score": 12}}
    for domain in ["missing.example.com", "../example.com"]:
        assert rpc("tools/call", name="get_report", arguments={"domain": domain})["isError"]
