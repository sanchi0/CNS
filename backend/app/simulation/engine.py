import ipaddress
import secrets
import struct
from collections import deque
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID, uuid4

from app.models.topology import Topology
from app.schemas.simulation import (
    PacketSummary,
    SimulationEvent,
    SimulationRequest,
)

INITIAL_TTL = 64
MAX_UDP_PAYLOAD_BYTES = 1200
FORWARDING_TYPES = {"router", "switch", "firewall"}
ENDPOINT_TYPES = {"pc", "server"}


class SimulationInputError(ValueError):
    pass


@dataclass(frozen=True)
class GeneratedDatagram:
    packet: PacketSummary
    raw_bytes: bytes


@dataclass(frozen=True)
class SimulationResult:
    simulation_id: UUID
    status: Literal["delivered", "blocked", "unreachable", "ttl_expired"]
    message: str
    packet: PacketSummary
    trace: list[SimulationEvent]
    raw_packet: bytes
    handshake: list[PacketSummary] | None = None
    exchange: list[PacketSummary] | None = None


def _internet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"

    total = sum(
        (data[index] << 8) | data[index + 1]
        for index in range(0, len(data), 2)
    )
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def create_udp_datagram(
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    payload: str,
) -> GeneratedDatagram:
    payload_bytes = payload.encode("utf-8")
    if not payload_bytes:
        raise SimulationInputError("Packet payload cannot be empty.")
    if len(payload_bytes) > MAX_UDP_PAYLOAD_BYTES:
        raise SimulationInputError(
            f"UTF-8 packet payload must not exceed {MAX_UDP_PAYLOAD_BYTES} bytes."
        )

    source_address = ipaddress.IPv4Address(source_ip)
    destination_address = ipaddress.IPv4Address(destination_ip)
    udp_length = 8 + len(payload_bytes)
    total_length = 20 + udp_length
    identification = secrets.randbelow(0x10000)

    udp_header_without_checksum = struct.pack(
        "!HHHH",
        source_port,
        destination_port,
        udp_length,
        0,
    )
    udp_pseudo_header = (
        source_address.packed
        + destination_address.packed
        + struct.pack("!BBH", 0, 17, udp_length)
    )
    udp_checksum = _internet_checksum(
        udp_pseudo_header + udp_header_without_checksum + payload_bytes
    )
    if udp_checksum == 0:
        udp_checksum = 0xFFFF
    udp_header = struct.pack(
        "!HHHH",
        source_port,
        destination_port,
        udp_length,
        udp_checksum,
    )
    ipv4_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        identification,
        0x4000,
        INITIAL_TTL,
        17,
        0,
        source_address.packed,
        destination_address.packed,
    )
    header_checksum = _internet_checksum(ipv4_header)
    ipv4_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        identification,
        0x4000,
        INITIAL_TTL,
        17,
        header_checksum,
        source_address.packed,
        destination_address.packed,
    )
    raw_bytes = ipv4_header + udp_header + payload_bytes

    return GeneratedDatagram(
        packet=PacketSummary(
            source_ip=str(source_address),
            destination_ip=str(destination_address),
            source_port=source_port,
            destination_port=destination_port,
            udp_checksum=udp_checksum,
            total_length=total_length,
            payload_length=len(payload_bytes),
            ttl=INITIAL_TTL,
            identification=identification,
            header_checksum=header_checksum,
            raw_packet_hex=raw_bytes.hex(),
        ),
        raw_bytes=raw_bytes,
    )


def create_tcp_segment(
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    sequence: int,
    acknowledgment: int,
    flags: list[str],
) -> GeneratedDatagram:
    source_address = ipaddress.IPv4Address(source_ip)
    destination_address = ipaddress.IPv4Address(destination_ip)
    flag_values = {"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08, "ACK": 0x10}
    tcp_flags = 0
    for flag in flags:
        tcp_flags |= flag_values[flag]

    tcp_length = 20
    tcp_header_without_checksum = struct.pack(
        "!HHIIHHHH",
        source_port,
        destination_port,
        sequence,
        acknowledgment,
        (5 << 12) | tcp_flags,
        65535,
        0,
        0,
    )
    pseudo_header = (
        source_address.packed
        + destination_address.packed
        + struct.pack("!BBH", 0, 6, tcp_length)
    )
    tcp_checksum = _internet_checksum(pseudo_header + tcp_header_without_checksum)
    tcp_header = struct.pack(
        "!HHIIHHHH",
        source_port,
        destination_port,
        sequence,
        acknowledgment,
        (5 << 12) | tcp_flags,
        65535,
        tcp_checksum,
        0,
    )

    total_length = 20 + tcp_length
    identification = secrets.randbelow(0x10000)
    ipv4_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        identification,
        0x4000,
        INITIAL_TTL,
        6,
        0,
        source_address.packed,
        destination_address.packed,
    )
    header_checksum = _internet_checksum(ipv4_header)
    ipv4_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        identification,
        0x4000,
        INITIAL_TTL,
        6,
        header_checksum,
        source_address.packed,
        destination_address.packed,
    )
    raw_bytes = ipv4_header + tcp_header

    return GeneratedDatagram(
        packet=PacketSummary(
            protocol="TCP",
            source_ip=str(source_address),
            destination_ip=str(destination_address),
            source_port=source_port,
            destination_port=destination_port,
            total_length=total_length,
            payload_length=0,
            ttl=INITIAL_TTL,
            identification=identification,
            header_checksum=header_checksum,
            tcp_sequence=sequence,
            tcp_acknowledgment=acknowledgment,
            tcp_flags=flags,
            tcp_checksum=tcp_checksum,
            raw_packet_hex=raw_bytes.hex(),
        ),
        raw_bytes=raw_bytes,
    )


def create_icmp_echo(
    source_ip: str,
    destination_ip: str,
    icmp_type: int,
    identifier: int,
    sequence: int,
    payload: str,
) -> GeneratedDatagram:
    payload_bytes = payload.encode("utf-8")
    if len(payload_bytes) > MAX_UDP_PAYLOAD_BYTES:
        raise SimulationInputError(
            f"UTF-8 packet payload must not exceed {MAX_UDP_PAYLOAD_BYTES} bytes."
        )

    source_address = ipaddress.IPv4Address(source_ip)
    destination_address = ipaddress.IPv4Address(destination_ip)
    icmp_header_without_checksum = struct.pack(
        "!BBHHH",
        icmp_type,
        0,
        0,
        identifier,
        sequence,
    )
    icmp_checksum = _internet_checksum(icmp_header_without_checksum + payload_bytes)
    icmp_bytes = (
        struct.pack("!BBHHH", icmp_type, 0, icmp_checksum, identifier, sequence)
        + payload_bytes
    )
    total_length = 20 + len(icmp_bytes)
    identification = secrets.randbelow(0x10000)
    ipv4_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        identification,
        0x4000,
        INITIAL_TTL,
        1,
        0,
        source_address.packed,
        destination_address.packed,
    )
    header_checksum = _internet_checksum(ipv4_header)
    ipv4_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        identification,
        0x4000,
        INITIAL_TTL,
        1,
        header_checksum,
        source_address.packed,
        destination_address.packed,
    )
    raw_bytes = ipv4_header + icmp_bytes
    return GeneratedDatagram(
        packet=PacketSummary(
            protocol="ICMP",
            source_ip=str(source_address),
            destination_ip=str(destination_address),
            icmp_type=icmp_type,
            icmp_code=0,
            icmp_identifier=identifier,
            icmp_sequence=sequence,
            icmp_checksum=icmp_checksum,
            total_length=total_length,
            payload_length=len(payload_bytes),
            ttl=INITIAL_TTL,
            identification=identification,
            header_checksum=header_checksum,
            raw_packet_hex=raw_bytes.hex(),
        ),
        raw_bytes=raw_bytes,
    )


def _find_path(
    nodes: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    source_id: str,
    destination_id: str,
) -> list[str] | None:
    adjacency: dict[str, list[str]] = {node_id: [] for node_id in nodes}
    for edge in edges:
        source = edge.get("source")
        target = edge.get("target")
        if source in adjacency and target in adjacency:
            adjacency[source].append(target)
            adjacency[target].append(source)

    previous: dict[str, str | None] = {source_id: None}
    pending = deque([source_id])
    while pending:
        current = pending.popleft()
        if current == destination_id:
            path = []
            while current is not None:
                path.append(current)
                current = previous[current]
            return list(reversed(path))

        for neighbor in adjacency[current]:
            if neighbor in previous:
                continue
            neighbor_type = nodes[neighbor].get("data", {}).get("deviceType")
            if neighbor != destination_id and neighbor_type not in FORWARDING_TYPES:
                continue
            previous[neighbor] = current
            pending.append(neighbor)
    return None


def _validate_endpoints(
    topology: Topology,
    request: SimulationRequest,
    protocol: str,
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, Any],
    dict[str, Any],
    str,
    str,
]:
    nodes = {node["id"]: node for node in topology.nodes}
    source = nodes.get(request.source_device_id)
    destination = nodes.get(request.destination_device_id)
    if source is None or destination is None:
        raise SimulationInputError("Select devices that belong to this topology.")
    if source["id"] == destination["id"]:
        raise SimulationInputError("Source and destination must be different devices.")

    source_data = source.get("data", {})
    destination_data = destination.get("data", {})
    if source_data.get("deviceType") not in ENDPOINT_TYPES:
        raise SimulationInputError(
            f"Only PCs and servers can originate simulated {protocol} packets."
        )
    if destination_data.get("deviceType") not in ENDPOINT_TYPES:
        raise SimulationInputError("The destination must be a PC or server.")

    source_ip = source_data.get("ipAddress")
    destination_ip = destination_data.get("ipAddress")
    if not source_ip or not destination_ip:
        raise SimulationInputError("Configure IPv4 addresses on both endpoint devices first.")

    return nodes, source, destination, str(source_ip), str(destination_ip)


def simulate_udp(
    topology: Topology,
    request: SimulationRequest,
) -> SimulationResult:
    nodes, source, destination, source_ip, destination_ip = _validate_endpoints(
        topology,
        request,
        "UDP",
    )
    source_data = source.get("data", {})
    destination_data = destination.get("data", {})

    datagram = create_udp_datagram(
        source_ip,
        destination_ip,
        request.source_port,
        request.destination_port,
        request.payload,
    )
    path = _find_path(nodes, topology.edges, source["id"], destination["id"])
    simulation_id = uuid4()
    trace = [
        SimulationEvent(
            hop=0,
            device_id=source["id"],
            device_name=source_data.get("label", source["id"]),
            device_type=source_data["deviceType"],
            action="originated",
            remaining_ttl=INITIAL_TTL,
            detail="IPv4/UDP datagram created by the virtual endpoint.",
        )
    ]

    if path is None:
        return SimulationResult(
            simulation_id=simulation_id,
            status="unreachable",
            message="No forwarding path connects these endpoints.",
            packet=datagram.packet,
            trace=trace,
            raw_packet=datagram.raw_bytes,
        )


    remaining_ttl = INITIAL_TTL
    for hop, device_id in enumerate(path[1:], start=1):
        device_data = nodes[device_id].get("data", {})
        device_type = device_data.get("deviceType")
        device_name = device_data.get("label", device_id)
        if device_type == "firewall" and device_data.get("firewallPolicy", "deny") != "allow":
            trace.append(
                SimulationEvent(
                    hop=hop,
                    device_id=device_id,
                    device_name=device_name,
                    device_type=device_type,
                    action="blocked",
                    remaining_ttl=remaining_ttl,
                    detail="Firewall policy denied the datagram.",
                )
            )
            return SimulationResult(
                simulation_id=simulation_id,
                status="blocked",
                message=f"Blocked by firewall “{device_name}”.",
                packet=datagram.packet,
                trace=trace,
                raw_packet=datagram.raw_bytes,
            )
        if device_type in {"router", "firewall"}:
            if remaining_ttl <= 1:
                trace.append(
                    SimulationEvent(
                        hop=hop,
                        device_id=device_id,
                        device_name=device_name,
                        device_type=device_type,
                        action="dropped",
                        remaining_ttl=0,
                        detail="IPv4 TTL expired before the destination was reached.",
                    )
                )
                return SimulationResult(
                    simulation_id=simulation_id,
                    status="ttl_expired",
                    message="The IPv4 TTL expired before the destination was reached.",
                    packet=datagram.packet,
                    trace=trace,
                    raw_packet=datagram.raw_bytes,
                )
            remaining_ttl -= 1
        is_destination = device_id == destination["id"]
        trace.append(
            SimulationEvent(
                hop=hop,
                device_id=device_id,
                device_name=device_name,
                device_type=device_type,
                action="delivered" if is_destination else "forwarded",
                remaining_ttl=remaining_ttl,
                detail=(
                    "Datagram delivered to the destination endpoint."
                    if is_destination
                    else f"Datagram forwarded by {device_type}."
                ),
            )
        )
    return SimulationResult(
        simulation_id=simulation_id,
        status="delivered",
        message=f"UDP datagram delivered to “{destination_data.get('label', destination['id'])}”.",
        packet=datagram.packet,
        trace=trace,
        raw_packet=datagram.raw_bytes,
    )


def _trace_packet(
    nodes: dict[str, dict[str, Any]],
    path: list[str] | None,
    source_device_id: str,
    packet_index: int,
    protocol: str,
    label: str,
) -> tuple[Literal["delivered", "blocked", "unreachable", "ttl_expired"], list[SimulationEvent]]:
    source_data = nodes[source_device_id].get("data", {})
    if path is None:
        return "unreachable", [
            SimulationEvent(
                hop=0,
                device_id=source_device_id,
                device_name=source_data.get("label", source_device_id),
                device_type=source_data.get("deviceType", "pc"),
                action="originated",
                remaining_ttl=INITIAL_TTL,
                detail=f"{protocol} {label} generated, but no forwarding path exists.",
                packet_index=packet_index,
            )
        ]

    trace = [
        SimulationEvent(
            hop=0,
            device_id=path[0],
            device_name=source_data.get("label", path[0]),
            device_type=source_data.get("deviceType", "pc"),
            action="originated",
            remaining_ttl=INITIAL_TTL,
            detail=f"{protocol} {label} generated by the virtual endpoint.",
            packet_index=packet_index,
        )
    ]
    remaining_ttl = INITIAL_TTL
    for hop, device_id in enumerate(path[1:], start=1):
        device_data = nodes[device_id].get("data", {})
        device_type = device_data.get("deviceType")
        device_name = device_data.get("label", device_id)
        if device_type == "firewall" and device_data.get("firewallPolicy", "deny") != "allow":
            trace.append(
                SimulationEvent(
                    hop=hop,
                    device_id=device_id,
                    device_name=device_name,
                    device_type=device_type,
                    action="blocked",
                    remaining_ttl=remaining_ttl,
                    detail=f"Firewall policy denied the {protocol} packet.",
                    packet_index=packet_index,
                )
            )
            return "blocked", trace
        if device_type in {"router", "firewall"}:
            if remaining_ttl <= 1:
                trace.append(
                    SimulationEvent(
                        hop=hop,
                        device_id=device_id,
                        device_name=device_name,
                        device_type=device_type,
                        action="dropped",
                        remaining_ttl=0,
                        detail="IPv4 TTL expired before forwarding.",
                        packet_index=packet_index,
                    )
                )
                return "ttl_expired", trace
            remaining_ttl -= 1
        is_destination = device_id == path[-1]
        trace.append(
            SimulationEvent(
                hop=hop,
                device_id=device_id,
                device_name=device_name,
                device_type=device_type,
                action="delivered" if is_destination else "forwarded",
                remaining_ttl=remaining_ttl,
                detail=(
                    f"{protocol} {label} delivered to the endpoint."
                    if is_destination
                    else f"{protocol} packet forwarded by {device_type}."
                ),
                packet_index=packet_index,
            )
        )
    return "delivered", trace


def simulate_tcp_handshake(
    topology: Topology,
    request: SimulationRequest,
) -> SimulationResult:
    nodes, source, destination, source_ip, destination_ip = _validate_endpoints(
        topology,
        request,
        "TCP",
    )
    client_sequence = secrets.randbits(32)
    server_sequence = secrets.randbits(32)
    handshake_steps = [
        (
            source["id"], destination["id"], source_ip, destination_ip,
            request.source_port, request.destination_port, client_sequence, 0,
            ["SYN"], "SYN",
        ),
        (
            destination["id"], source["id"], destination_ip, source_ip,
            request.destination_port, request.source_port, server_sequence,
            (client_sequence + 1) & 0xFFFFFFFF, ["SYN", "ACK"], "SYN-ACK",
        ),
        (
            source["id"], destination["id"], source_ip, destination_ip,
            request.source_port, request.destination_port,
            (client_sequence + 1) & 0xFFFFFFFF,
            (server_sequence + 1) & 0xFFFFFFFF, ["ACK"], "ACK",
        ),
    ]
    segments: list[PacketSummary] = []
    trace: list[SimulationEvent] = []
    status: Literal["delivered", "blocked", "unreachable", "ttl_expired"] = "delivered"
    for packet_index, step in enumerate(handshake_steps):
        (
            route_source, route_destination, segment_source_ip,
            segment_destination_ip, source_port, destination_port,
            sequence, acknowledgment, flags, label,
        ) = step
        segment = create_tcp_segment(
            segment_source_ip, segment_destination_ip, source_port,
            destination_port, sequence, acknowledgment, flags,
        )
        segments.append(segment.packet)
        path = _find_path(nodes, topology.edges, route_source, route_destination)
        segment_status, segment_trace = _trace_packet(
            nodes, path, route_source, packet_index, "TCP", label,
        )
        trace.extend(segment_trace)
        if segment_status != "delivered":
            status = segment_status
            break

    final_segment = segments[-1]
    if status == "delivered":
        message = (
            f"TCP three-way handshake completed between "
            f"“{source.get('data', {}).get('label', source['id'])}” and "
            f"“{destination.get('data', {}).get('label', destination['id'])}”."
        )
    else:
        message = f"TCP handshake stopped: {status.replace('_', ' ')}."
    return SimulationResult(
        simulation_id=uuid4(),
        status=status,
        message=message,
        packet=final_segment,
        trace=trace,
        raw_packet=bytes.fromhex(final_segment.raw_packet_hex or ""),
        handshake=segments,
    )


def simulate_icmp_echo(
    topology: Topology,
    request: SimulationRequest,
) -> SimulationResult:
    nodes, source, destination, source_ip, destination_ip = _validate_endpoints(
        topology,
        request,
        "ICMP",
    )
    identifier = secrets.randbelow(0x10000)
    sequence = secrets.randbelow(0x10000)
    exchange_steps = [
        (
            source["id"], destination["id"], source_ip, destination_ip,
            8, "Echo request",
        ),
        (
            destination["id"], source["id"], destination_ip, source_ip,
            0, "Echo reply",
        ),
    ]
    packets: list[PacketSummary] = []
    trace: list[SimulationEvent] = []
    status: Literal["delivered", "blocked", "unreachable", "ttl_expired"] = "delivered"
    for packet_index, step in enumerate(exchange_steps):
        (
            route_source,
            route_destination,
            packet_source_ip,
            packet_destination_ip,
            icmp_type,
            label,
        ) = step
        generated = create_icmp_echo(
            packet_source_ip,
            packet_destination_ip,
            icmp_type,
            identifier,
            sequence,
            request.payload,
        )
        packets.append(generated.packet)
        path = _find_path(nodes, topology.edges, route_source, route_destination)
        packet_status, packet_trace = _trace_packet(
            nodes,
            path,
            route_source,
            packet_index,
            "ICMP",
            label,
        )
        trace.extend(packet_trace)
        if packet_status != "delivered":
            status = packet_status
            break

    final_packet = packets[-1]
    if status == "delivered":
        message = (
            f"ICMP echo completed between "
            f"“{source.get('data', {}).get('label', source['id'])}” and "
            f"“{destination.get('data', {}).get('label', destination['id'])}”."
        )
    else:
        message = f"ICMP echo stopped: {status.replace('_', ' ')}."
    return SimulationResult(
        simulation_id=uuid4(),
        status=status,
        message=message,
        packet=final_packet,
        trace=trace,
        raw_packet=bytes.fromhex(final_packet.raw_packet_hex or ""),
        exchange=packets,
    )
