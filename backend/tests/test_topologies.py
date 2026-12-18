import pytest


def example_topology(name: str = "Office lab") -> dict:
    return {
        "name": name,
        "nodes": [
            {
                "id": "pc-1",
                "position": {"x": 80, "y": 120},
                "data": {
                    "label": "PC 1",
                    "deviceType": "pc",
                    "ipAddress": "192.168.10.10",
                },
            },
            {
                "id": "switch-1",
                "position": {"x": 300, "y": 120},
                "data": {
                    "label": "Switch 1",
                    "deviceType": "switch",
                    "ipAddress": None,
                },
            },
        ],
        "edges": [
            {
                "id": "link-pc-switch",
                "source": "pc-1",
                "target": "switch-1",
                "sourceHandle": "right",
                "targetHandle": "left",
                "connectionType": "copper-straight-through",
            }
        ],
    }


@pytest.mark.anyio
async def test_topology_crud_round_trip(client) -> None:
    created = await client.post("/api/v1/topologies", json=example_topology())
    assert created.status_code == 201
    saved = created.json()
    topology_id = saved["id"]
    assert saved["nodes"][0]["data"]["ipAddress"] == "192.168.10.10"
    assert saved["edges"][0]["source"] == "pc-1"
    assert saved["edges"][0]["connectionType"] == "copper-straight-through"

    listed = await client.get("/api/v1/topologies")
    assert [topology["id"] for topology in listed.json()] == [topology_id]

    updated_payload = example_topology("Updated office lab")
    updated = await client.put(
        f"/api/v1/topologies/{topology_id}",
        json=updated_payload,
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "Updated office lab"

    deleted = await client.delete(f"/api/v1/topologies/{topology_id}")
    assert deleted.status_code == 204
    missing = await client.get(f"/api/v1/topologies/{topology_id}")
    assert missing.status_code == 404


@pytest.mark.anyio
async def test_topology_rejects_connections_to_unknown_devices(client) -> None:
    payload = example_topology()
    payload["edges"][0]["target"] = "missing-device"

    response = await client.post("/api/v1/topologies", json=payload)

    assert response.status_code == 422
    assert "Connections must reference devices" in response.text


@pytest.mark.anyio
async def test_topology_rejects_duplicate_device_addresses(client) -> None:
    payload = example_topology()
    payload["nodes"][1]["data"]["ipAddress"] = "192.168.10.10"

    response = await client.post("/api/v1/topologies", json=payload)

    assert response.status_code == 422
    assert "unique IPv4 address" in response.text


@pytest.mark.anyio
async def test_topology_rejects_unsupported_connection_type(client) -> None:
    payload = example_topology()
    payload["edges"][0]["connectionType"] = "wireless"

    response = await client.post("/api/v1/topologies", json=payload)

    assert response.status_code == 422
    assert "connectionType" in response.text
