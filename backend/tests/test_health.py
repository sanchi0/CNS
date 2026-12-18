import pytest


@pytest.mark.anyio
async def test_health_endpoint_reports_api_status(client) -> None:
    response = await client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "api",
        "version": "0.6.0",
    }


@pytest.mark.anyio
async def test_cors_allows_local_frontend_and_rejects_other_origins(client) -> None:
    local = await client.options(
        "/api/v1/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    external = await client.options(
        "/api/v1/health",
        headers={
            "Origin": "https://example.invalid",
            "Access-Control-Request-Method": "GET",
        },
    )

    assert local.status_code == 200
    assert local.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert external.status_code == 400
    assert "access-control-allow-origin" not in external.headers
