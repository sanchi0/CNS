import ipaddress
import struct

import pytest

from app.simulation.engine import _internet_checksum


def simulation_topology(
    *,
    with_firewall: bool = False,
    connected: bool = True,
    source_ip: str | None = "10.0.0.1",
) -> dict:
    nodes = [
        {
            "id": "pc-a",
            "position": {"x": 0, "y": 0},
            "data": {
                "label": "PC A",
                "deviceType": "pc",
                "ipAddress": source_ip,
            },
        },
        {
            "id": "pc-b",
            "position": {"x": 300, "y": 0},
            "data": {
                "label": "PC B",
                "deviceType": "pc",
                "ipAddress": "10.0.0.2",
            },
        },
    ]
    edges = []
    if with_firewall:
        nodes.insert(
            1,
            {
                "id": "fw-1",
                "position": {"x": 150, "y": 0},
                "data": {
                    "label": "Boundary firewall",
                    "deviceType": "firewall",
                    "ipAddress": None,
                },
            },
        )
        if connected:
            edges.extend(
                [
                    {"id": "link-a-fw", "source": "pc-a", "target": "fw-1"},
                    {"id": "link-fw-b", "source": "fw-1", "target": "pc-b"},
                ]
            )
    elif connected:
        nodes.insert(
            1,
            {
                "id": "sw-1",
                "position": {"x": 150, "y": 0},
                "data": {
                    "label": "Access switch",
                    "deviceType": "switch",
                    "ipAddress": None,
                },
            },
        )
        edges.extend(
            [
                {"id": "link-a-sw", "source": "pc-a", "target": "sw-1"},
                {"id": "link-sw-b", "source": "sw-1", "target": "pc-b"},
            ]
        )

    return {"name": "Simulation lab", "nodes": nodes, "edges": edges}


async def save_topology(client, topology: dict) -> int:
    response = await client.post("/api/v1/topologies", json=topology)
    assert response.status_code == 201
    return response.json()["id"]


@pytest.mark.anyio
async def test_simulation_generates_and_retains_an_ipv4_udp_datagram(client) -> None:
    topology_id = await save_topology(client, simulation_topology())

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "source_port": 53000,
            "destination_port": 9000,
            "payload": "hello simulation",
            "retain_packet": True,
        },
    )

    assert response.status_code == 201
    simulation = response.json()
    assert simulation["status"] == "delivered"
    assert [event["action"] for event in simulation["trace"]] == [
        "originated",
        "forwarded",
        "delivered",
    ]
    packet = bytes.fromhex(simulation["packet"]["raw_packet_hex"])
    assert len(packet) == simulation["packet"]["total_length"]
    assert packet[12:16] == ipaddress.IPv4Address("10.0.0.1").packed
    assert packet[16:20] == ipaddress.IPv4Address("10.0.0.2").packed
    assert struct.unpack_from("!H", packet, 10)[0] == simulation["packet"]["header_checksum"]
    assert struct.unpack_from("!HH", packet, 20) == (53000, 9000)
    assert packet[28:] == b"hello simulation"
    checksum_words = struct.unpack("!10H", packet[:20])
    checksum_sum = sum(checksum_words)
    while checksum_sum >> 16:
        checksum_sum = (checksum_sum & 0xFFFF) + (checksum_sum >> 16)
    assert checksum_sum == 0xFFFF
    udp_length = struct.unpack_from("!H", packet, 24)[0]
    udp_pseudo_header = packet[12:20] + b"\x00\x11" + struct.pack("!H", udp_length)
    assert _internet_checksum(udp_pseudo_header + packet[20:]) == 0
    assert simulation["payload_retained"] is True

    saved = await client.get(f"/api/v1/simulations/{simulation['simulation_id']}")
    assert saved.status_code == 200
    assert saved.json()["packet"]["raw_packet_hex"] == simulation["packet"]["raw_packet_hex"]


@pytest.mark.anyio
async def test_firewall_denies_by_default(client) -> None:
    topology_id = await save_topology(
        client,
        simulation_topology(with_firewall=True),
    )

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "payload": "should be blocked",
        },
    )

    assert response.status_code == 201
    simulation = response.json()
    assert simulation["status"] == "blocked"
    assert simulation["trace"][-1]["device_id"] == "fw-1"
    assert simulation["trace"][-1]["action"] == "blocked"


@pytest.mark.anyio
async def test_firewall_allows_traffic_when_policy_is_configured(client) -> None:
    topology = simulation_topology(with_firewall=True)
    topology["nodes"][1]["data"]["firewallPolicy"] = "allow"
    topology_id = await save_topology(client, topology)

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "payload": "allowed",
        },
    )

    assert response.status_code == 201
    simulation = response.json()
    assert simulation["status"] == "delivered"
    assert simulation["trace"][1]["device_type"] == "firewall"
    assert simulation["trace"][1]["remaining_ttl"] == 63


@pytest.mark.anyio
async def test_simulation_reports_unreachable_endpoints_without_a_path(client) -> None:
    topology_id = await save_topology(
        client,
        simulation_topology(connected=False),
    )

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "payload": "no link",
        },
    )

    assert response.status_code == 201
    simulation = response.json()
    assert simulation["status"] == "unreachable"
    assert [event["action"] for event in simulation["trace"]] == ["originated"]


@pytest.mark.anyio
async def test_packet_bytes_are_not_retained_without_explicit_opt_in(client) -> None:
    topology_id = await save_topology(client, simulation_topology())

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "payload": "transient",
        },
    )
    simulation = response.json()
    saved = await client.get(f"/api/v1/simulations/{simulation['simulation_id']}")

    assert response.status_code == 201
    assert simulation["packet"]["raw_packet_hex"]
    assert simulation["payload_retained"] is False
    assert saved.status_code == 200
    assert saved.json()["packet"]["raw_packet_hex"] is None


@pytest.mark.anyio
async def test_tcp_simulation_generates_a_valid_three_way_handshake(client) -> None:
    topology_id = await save_topology(client, simulation_topology())

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "protocol": "TCP",
            "source_port": 51000,
            "destination_port": 443,
            "retain_packet": True,
        },
    )

    assert response.status_code == 201
    simulation = response.json()
    assert simulation["status"] == "delivered"
    assert [segment["tcp_flags"] for segment in simulation["handshake"]] == [
        ["SYN"],
        ["SYN", "ACK"],
        ["ACK"],
    ]
    syn, syn_ack, ack = simulation["handshake"]
    assert syn_ack["tcp_acknowledgment"] == (syn["tcp_sequence"] + 1) & 0xFFFFFFFF
    assert ack["tcp_sequence"] == syn_ack["tcp_acknowledgment"]
    assert ack["tcp_acknowledgment"] == (syn_ack["tcp_sequence"] + 1) & 0xFFFFFFFF

    for segment in simulation["handshake"]:
        packet = bytes.fromhex(segment["raw_packet_hex"])
        assert packet[9] == 6
        assert len(packet) == segment["total_length"] == 40
        assert struct.unpack_from("!HH", packet, 20) == (
            segment["source_port"],
            segment["destination_port"],
        )
        tcp_length = len(packet) - 20
        pseudo_header = packet[12:20] + b"\x00\x06" + struct.pack("!H", tcp_length)
        assert _internet_checksum(pseudo_header + packet[20:]) == 0

    saved = await client.get(f"/api/v1/simulations/{simulation['simulation_id']}")
    assert saved.status_code == 200
    assert len(saved.json()["handshake"]) == 3
    assert all(segment["raw_packet_hex"] for segment in saved.json()["handshake"])


@pytest.mark.anyio
async def test_tcp_handshake_bytes_are_only_persisted_after_opt_in(client) -> None:
    topology_id = await save_topology(client, simulation_topology())

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "protocol": "TCP",
        },
    )

    simulation = response.json()
    assert simulation["payload_retained"] is False
    assert all(segment["raw_packet_hex"] for segment in simulation["handshake"])
    saved = await client.get(
        f"/api/v1/simulations/{simulation['simulation_id']}"
    )
    assert saved.json()["packet"]["raw_packet_hex"] is None
    assert all(
        segment["raw_packet_hex"] is None
        for segment in saved.json()["handshake"]
    )


@pytest.mark.anyio
async def test_firewall_stops_tcp_handshake_at_the_first_blocked_segment(client) -> None:
    topology_id = await save_topology(
        client,
        simulation_topology(with_firewall=True),
    )

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "protocol": "TCP",
        },
    )

    simulation = response.json()
    assert response.status_code == 201
    assert simulation["status"] == "blocked"
    assert [segment["tcp_flags"] for segment in simulation["handshake"]] == [["SYN"]]
    assert simulation["trace"][-1]["action"] == "blocked"
    assert simulation["trace"][-1]["packet_index"] == 0


@pytest.mark.anyio
async def test_icmp_simple_pdu_generates_echo_request_and_reply(client) -> None:
    topology_id = await save_topology(client, simulation_topology())

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "protocol": "ICMP",
            "payload": "simple PDU",
            "retain_packet": True,
        },
    )

    assert response.status_code == 201
    simulation = response.json()
    assert simulation["status"] == "delivered"
    assert [packet["icmp_type"] for packet in simulation["exchange"]] == [8, 0]
    request_packet, reply_packet = simulation["exchange"]
    assert request_packet["source_ip"] == "10.0.0.1"
    assert request_packet["destination_ip"] == "10.0.0.2"
    assert reply_packet["source_ip"] == request_packet["destination_ip"]
    assert reply_packet["destination_ip"] == request_packet["source_ip"]
    assert request_packet["icmp_identifier"] == reply_packet["icmp_identifier"]
    assert request_packet["icmp_sequence"] == reply_packet["icmp_sequence"]

    for packet_summary in simulation["exchange"]:
        packet = bytes.fromhex(packet_summary["raw_packet_hex"])
        assert packet[9] == 1
        assert len(packet) == packet_summary["total_length"]
        assert _internet_checksum(packet[:20]) == 0
        assert _internet_checksum(packet[20:]) == 0
        assert packet[28:] == b"simple PDU"


@pytest.mark.anyio
async def test_icmp_simple_pdu_is_blocked_by_default_firewall(client) -> None:
    topology_id = await save_topology(
        client,
        simulation_topology(with_firewall=True),
    )

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "protocol": "ICMP",
        },
    )

    simulation = response.json()
    assert response.status_code == 201
    assert simulation["status"] == "blocked"
    assert [packet["icmp_type"] for packet in simulation["exchange"]] == [8]
    assert simulation["trace"][-1]["action"] == "blocked"


@pytest.mark.anyio
async def test_simulation_rejects_endpoints_without_ipv4_addresses(client) -> None:
    topology_id = await save_topology(
        client,
        simulation_topology(source_ip=None),
    )

    response = await client.post(
        "/api/v1/simulations/transmit",
        json={
            "topology_id": topology_id,
            "source_device_id": "pc-a",
            "destination_device_id": "pc-b",
            "payload": "not transmitted",
        },
    )

    assert response.status_code == 422
    assert "Configure IPv4 addresses" in response.text
