import pytest
from httpx import ASGITransport, AsyncClient

from app.core.settings import settings
from app.main import app


@pytest.mark.anyio
async def test_sqlite_startup_initializes_topology_persistence(
    tmp_path,
    monkeypatch,
) -> None:
    database_path = tmp_path / "netsec.db"
    monkeypatch.setattr(
        settings,
        "database_url",
        f"sqlite:///{database_path.as_posix()}",
    )

    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            created = await client.post(
                "/api/v1/topologies",
                json={
                    "name": "Local SQLite lab",
                    "nodes": [
                        {
                            "id": "pc-1",
                            "position": {"x": 0, "y": 0},
                            "data": {
                                "label": "PC 1",
                                "deviceType": "pc",
                                "ipAddress": "192.168.1.10",
                            },
                        }
                    ],
                    "edges": [],
                },
            )
            assert created.status_code == 201

            listed = await client.get("/api/v1/topologies")
            assert listed.status_code == 200
            assert listed.json()[0]["name"] == "Local SQLite lab"
            assert listed.json()[0]["nodes"][0]["data"]["ipAddress"] == "192.168.1.10"

    assert database_path.exists()
