import shutil
import socket

import pytest

from app.core.settings import settings
from app.tls.server import tls_demo_server


@pytest.mark.anyio
async def test_topology_simulation_analysis_and_https_workflow(
    client,
    monkeypatch,
    tmp_path,
) -> None:
    openssl_path = shutil.which("openssl")
    if openssl_path is None:
        pytest.skip("OpenSSL is required for the full-platform TLS workflow test.")

    topology_response = await client.post(
        "/api/v1/topologies",
        json={
            "name": "Full-platform integration lab",
            "nodes": [
                {
                    "id": "client-pc",
                    "position": {"x": 0, "y": 0},
                    "data": {
                        "label": "Client PC",
                        "deviceType": "pc",
                        "ipAddress": "198.51.100.10",
                    },
                },
                {
                    "id": "access-switch",
                    "position": {"x": 200, "y": 0},
                    "data": {
                        "label": "Access switch",
                        "deviceType": "switch",
                        "ipAddress": None,
                    },
                },
                {
                    "id": "demo-server",
                    "position": {"x": 400, "y": 0},
                    "data": {
                        "label": "Demo server",
                        "deviceType": "server",
                        "ipAddress": "198.51.100.20",
                    },
                },
            ],
            "edges": [
                {"id": "client-switch", "source": "client-pc", "target": "access-switch"},
                {"id": "switch-server", "source": "access-switch", "target": "demo-server"},
            ],
        },
    )
    assert topology_response.status_code == 201
    topology_id = topology_response.json()["id"]

    simulation_response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "client-pc",
            "destination_device_id": "demo-server",
            "payload": "end-to-end verified",
            "retain_packet": True,
        },
    )
    assert simulation_response.status_code == 201
    simulation_id = simulation_response.json()["simulation_id"]
    assert simulation_response.json()["status"] == "delivered"

    retained_runs = await client.get("/api/v1/analysis/simulations")
    assert any(run["simulation_id"] == simulation_id for run in retained_runs.json())
    analysis_response = await client.get(
        f"/api/v1/analysis/simulations/{simulation_id}?engine=scapy"
    )
    assert analysis_response.status_code == 200
    assert analysis_response.json()["packet"]["payload_preview"] == "end-to-end verified"
    assert analysis_response.json()["packet"]["udp_checksum_valid"] is True

    pdu_response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "client-pc",
            "destination_device_id": "demo-server",
            "protocol": "ICMP",
            "payload": "simple PDU integration",
            "retain_packet": True,
        },
    )
    assert pdu_response.status_code == 201
    pdu = pdu_response.json()
    assert pdu["status"] == "delivered"
    assert [packet["icmp_type"] for packet in pdu["exchange"]] == [8, 0]
    for packet_index, expected_type in enumerate([8, 0]):
        pdu_analysis = await client.get(
            f"/api/v1/analysis/simulations/{pdu['simulation_id']}"
            f"?engine=scapy&packet_index={packet_index}"
        )
        assert pdu_analysis.status_code == 200
        assert pdu_analysis.json()["packet"]["icmp_type"] == expected_type
        assert pdu_analysis.json()["packet"]["icmp_checksum_valid"] is True

    tcp_simulation_response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "client-pc",
            "destination_device_id": "demo-server",
            "protocol": "TCP",
            "source_port": 51000,
            "destination_port": 443,
            "retain_packet": True,
        },
    )
    assert tcp_simulation_response.status_code == 201
    tcp_simulation = tcp_simulation_response.json()
    tcp_simulation_id = tcp_simulation["simulation_id"]
    assert tcp_simulation["status"] == "delivered"
    assert [segment["tcp_flags"] for segment in tcp_simulation["handshake"]] == [
        ["SYN"],
        ["SYN", "ACK"],
        ["ACK"],
    ]

    for packet_index, expected_flags in enumerate(
        [["SYN"], ["SYN", "ACK"], ["ACK"]]
    ):
        tcp_analysis_response = await client.get(
            f"/api/v1/analysis/simulations/{tcp_simulation_id}"
            f"?engine=scapy&packet_index={packet_index}"
        )
        assert tcp_analysis_response.status_code == 200
        tcp_analysis = tcp_analysis_response.json()
        assert tcp_analysis["packet"]["protocol"] == "TCP"
        assert tcp_analysis["packet"]["tcp_flags"] == expected_flags
        assert tcp_analysis["packet"]["tcp_checksum_valid"] is True
        assert tcp_analysis["packet"]["ipv4_checksum_valid"] is True

    certificate_path = tmp_path / "integration-cert.pem"
    key_path = tmp_path / "integration-key.pem"
    with socket.socket() as test_socket:
        test_socket.bind(("127.0.0.1", 0))
        tls_port = test_socket.getsockname()[1]
    monkeypatch.setattr(settings, "tls_cert_file", certificate_path)
    monkeypatch.setattr(settings, "tls_key_file", key_path)
    monkeypatch.setattr(settings, "tls_port", tls_port)
    monkeypatch.setenv("NETSEC_OPENSSL_PATH", openssl_path)

    try:
        generated = await client.post("/api/v1/tls/certificate/generate")
        assert generated.status_code == 200
        started = await client.post("/api/v1/tls/start")
        assert started.status_code == 200

        exchange = await client.post(
            "/api/v1/tls/exchange",
            json={"message": "same app, actual TLS"},
        )
        assert exchange.status_code == 200
        assert exchange.json()["echoed_message"] == "same app, actual TLS"
        assert exchange.json()["handshake"]["tls_version"] in {"TLSv1.2", "TLSv1.3"}
        assert exchange.json()["handshake"]["certificate"]["sha256_fingerprint"]

        stopped = await client.post("/api/v1/tls/stop")
        assert stopped.status_code == 200
        assert stopped.json()["running"] is False
    finally:
        tls_demo_server.stop()
