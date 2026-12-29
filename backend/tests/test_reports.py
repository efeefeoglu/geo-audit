from unittest.mock import AsyncMock, Mock, call

from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app import reports


def test_mcp(monkeypatch):
    results = [Mock(), Mock()]
    for i, report in enumerate(results):
        report.model_dump.return_value = {"schema": {"score": i}}
    audit = AsyncMock(side_effect=[*results, RuntimeError("internal")])
    monkeypatch.setattr(reports, "run_audit", audit)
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
    assert rpc("tools/call", name="get_report", arguments={"domain": "../example.com"})["isError"]
    audit.assert_not_awaited()
    for i, report in enumerate(results):
        result = rpc("tools/call", name="get_report", arguments={"domain": "Example.com."})
        assert result["structuredContent"] == {"schema": {"score": i}}
        report.model_dump.assert_called_once_with(mode="json", by_alias=True)
    assert audit.await_args_list == [call("https://example.com/")] * 2
    assert rpc("tools/call", name="get_report", arguments={"domain": "example.com"})["isError"]
