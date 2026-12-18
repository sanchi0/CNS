import os
import shutil
from pathlib import Path

import pytest


async def create_simulation(
    client,
    retain_packet: bool,
    protocol: str = "UDP",
) -> str:
    topology_response = await client.post(
        "/api/v1/topologies",
        json={
            "name": "Analysis lab",
            "nodes": [
                {
                    "id": "source",
                    "position": {"x": 0, "y": 0},
                    "data": {
                        "label": "Source PC",
                        "deviceType": "pc",
                        "ipAddress": "192.0.2.10",
                    },
                },
                {
                    "id": "destination",
                    "position": {"x": 200, "y": 0},
                    "data": {
                        "label": "Destination PC",
                        "deviceType": "pc",
                        "ipAddress": "192.0.2.20",
                    },
                },
            ],
            "edges": [
                {"id": "link", "source": "source", "target": "destination"}
            ],
        },
    )
    assert topology_response.status_code == 201
    topology_id = topology_response.json()["id"]

    simulation_response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "source",
            "destination_device_id": "destination",
            "protocol": protocol,
            "source_port": 51000,
            "destination_port": 8123,
            "payload": "inspect this packet" if protocol != "TCP" else "",
            "retain_packet": retain_packet,
        },
    )
    assert simulation_response.status_code == 201
    return simulation_response.json()["simulation_id"]


@pytest.mark.anyio
async def test_scapy_analyzes_the_retained_simulator_datagram(client) -> None:
    simulation_id = await create_simulation(client, retain_packet=True)

    response = await client.get(
        f"/api/v1/analysis/simulations/{simulation_id}?engine=scapy"
    )

    assert response.status_code == 200
    analysis = response.json()
    assert analysis["analyzer"] == "scapy"
    assert analysis["packet"]["source_ip"] == "192.0.2.10"
    assert analysis["packet"]["destination_ip"] == "192.0.2.20"
    assert analysis["packet"]["source_port"] == 51000
    assert analysis["packet"]["destination_port"] == 8123
    assert analysis["packet"]["payload_preview"] == "inspect this packet"
    assert analysis["packet"]["ipv4_checksum_valid"] is True
    assert analysis["packet"]["udp_checksum_valid"] is True
    assert "IP" in analysis["packet"]["layer_stack"]
    assert "UDP" in analysis["packet"]["layer_stack"]


@pytest.mark.anyio
async def test_scapy_analyzes_each_retained_tcp_handshake_segment(client) -> None:
    simulation_id = await create_simulation(
        client,
        retain_packet=True,
        protocol="TCP",
    )
    retained = await client.get("/api/v1/analysis/simulations")
    assert retained.status_code == 200
    assert retained.json()[0]["protocol"] == "TCP"
    assert retained.json()[0]["packet_count"] == 3

    expected_flags = [["SYN"], ["SYN", "ACK"], ["ACK"]]
    for packet_index, flags in enumerate(expected_flags):
        response = await client.get(
            f"/api/v1/analysis/simulations/{simulation_id}"
            f"?engine=scapy&packet_index={packet_index}"
        )

        assert response.status_code == 200
        analysis = response.json()
        assert analysis["packet_index"] == packet_index
        assert analysis["packet"]["protocol"] == "TCP"
        assert analysis["packet"]["tcp_flags"] == flags
        assert analysis["packet"]["tcp_checksum_valid"] is True
        assert analysis["packet"]["ipv4_checksum_valid"] is True
        assert "TCP" in analysis["packet"]["layer_stack"]


@pytest.mark.anyio
async def test_scapy_analyzes_icmp_echo_request_and_reply(client) -> None:
    simulation_id = await create_simulation(
        client,
        retain_packet=True,
        protocol="ICMP",
    )
    retained = await client.get("/api/v1/analysis/simulations")
    assert retained.json()[0]["protocol"] == "ICMP"
    assert retained.json()[0]["packet_count"] == 2

    for packet_index, expected_type in enumerate([8, 0]):
        response = await client.get(
            f"/api/v1/analysis/simulations/{simulation_id}"
            f"?engine=scapy&packet_index={packet_index}"
        )

        assert response.status_code == 200
        analysis = response.json()
        assert analysis["packet_index"] == packet_index
        assert analysis["packet"]["protocol"] == "ICMP"
        assert analysis["packet"]["icmp_type"] == expected_type
        assert analysis["packet"]["icmp_checksum_valid"] is True
        assert analysis["packet"]["ipv4_checksum_valid"] is True
        assert analysis["packet"]["source_port"] is None
        assert "ICMP" in analysis["packet"]["layer_stack"]


@pytest.mark.anyio
async def test_analyzer_only_lists_runs_with_retained_packet_bytes(client) -> None:
    retained_id = await create_simulation(client, retain_packet=True)
    await create_simulation(client, retain_packet=False)

    response = await client.get("/api/v1/analysis/simulations")

    assert response.status_code == 200
    assert [run["simulation_id"] for run in response.json()] == [retained_id]


@pytest.mark.anyio
async def test_analyzer_rejects_runs_without_retained_packet_bytes(client) -> None:
    simulation_id = await create_simulation(client, retain_packet=False)

    response = await client.get(f"/api/v1/analysis/simulations/{simulation_id}")

    assert response.status_code == 409
    assert "retained" in response.json()["detail"]


@pytest.mark.anyio
async def test_tshark_engine_reports_missing_executable(client, monkeypatch) -> None:
    simulation_id = await create_simulation(client, retain_packet=True)
    monkeypatch.setenv(
        "NETSEC_TSHARK_PATH",
        "C:\\NETSEC_TEST_MISSING\\tshark.exe",
    )

    response = await client.get(
        f"/api/v1/analysis/simulations/{simulation_id}?engine=tshark"
    )

    assert response.status_code == 503
    assert "NETSEC_TSHARK_PATH" in response.json()["detail"]


@pytest.mark.anyio
async def test_tshark_engine_analyzes_retained_packet(client, monkeypatch) -> None:
    tshark_path = (
        os.getenv("NETSEC_TSHARK_PATH")
        or shutil.which("tshark")
        or r"C:\Program Files\Wireshark\tshark.exe"
    )
    if not Path(tshark_path).is_file():
        pytest.skip("TShark is not installed.")
    monkeypatch.setenv("NETSEC_TSHARK_PATH", tshark_path)
    simulation_id = await create_simulation(client, retain_packet=True)

    response = await client.get(
        f"/api/v1/analysis/simulations/{simulation_id}?engine=tshark"
    )

    assert response.status_code == 200
    analysis = response.json()
    assert analysis["analyzer"] == "tshark"
    assert analysis["packet"]["source_ip"] == "192.0.2.10"
    assert analysis["packet"]["destination_ip"] == "192.0.2.20"
    assert analysis["packet"]["source_port"] == 51000
    assert analysis["packet"]["destination_port"] == 8123
    assert "IP" in analysis["packet"]["layer_stack"]
    assert "UDP" in analysis["packet"]["layer_stack"]
