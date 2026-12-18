import ipaddress
import struct

from scapy.compat import raw
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.utils import checksum

from app.schemas.analysis import PacketDetails


class PacketAnalysisError(ValueError):
    pass


def analyze_with_scapy(packet_bytes: bytes) -> PacketDetails:
    if not packet_bytes:
        raise PacketAnalysisError("The retained simulation packet is empty.")

    packet = IP(packet_bytes)
    if not packet.haslayer(IP) or not (
        packet.haslayer(UDP) or packet.haslayer(TCP) or packet.haslayer(ICMP)
    ):
        raise PacketAnalysisError(
            "The retained packet is not an IPv4/UDP, IPv4/TCP, or IPv4/ICMP packet."
        )

    ipv4 = packet[IP]
    header_length = int(ipv4.ihl or 0) * 4
    if header_length < 20 or header_length > len(packet_bytes):
        raise PacketAnalysisError("The retained packet has an invalid IPv4 header length.")

    ip_total_length = int(ipv4.len or 0)
    if ip_total_length != len(packet_bytes):
        raise PacketAnalysisError("The IPv4 length does not match the retained packet bytes.")

    ip_checksum_valid = checksum(packet_bytes[:header_length]) == 0
    warnings = []
    if not ip_checksum_valid:
        warnings.append("IPv4 header checksum is invalid.")
    udp_length = None
    udp_checksum = None
    udp_checksum_valid = None
    tcp_sequence = None
    tcp_acknowledgment = None
    tcp_flags: list[str] = []
    tcp_checksum = None
    tcp_checksum_valid = None
    icmp_type = None
    icmp_code = None
    icmp_identifier = None
    icmp_sequence = None
    icmp_checksum = None
    icmp_checksum_valid = None

    if packet.haslayer(UDP):
        transport = packet[UDP]
        protocol = "UDP"
        udp_length = int(transport.len or 0)
        if udp_length != ip_total_length - header_length:
            raise PacketAnalysisError("The UDP length does not match its IPv4 payload.")
        transport_bytes = raw(transport)
        pseudo_header = (
            ipaddress.IPv4Address(ipv4.src).packed
            + ipaddress.IPv4Address(ipv4.dst).packed
            + struct.pack("!BBH", 0, 17, udp_length)
        )
        udp_checksum = int(transport.chksum or 0)
        udp_checksum_valid = (
            None
            if udp_checksum == 0
            else checksum(pseudo_header + transport_bytes) == 0
        )
        if udp_checksum_valid is False:
            warnings.append("UDP checksum is invalid.")
        source_port = int(transport.sport)
        destination_port = int(transport.dport)
        payload = raw(transport.payload)
    elif packet.haslayer(TCP):
        transport = packet[TCP]
        protocol = "TCP"
        tcp_header_length = int(transport.dataofs or 0) * 4
        ip_payload_length = ip_total_length - header_length
        if tcp_header_length < 20 or tcp_header_length > ip_payload_length:
            raise PacketAnalysisError("The retained packet has an invalid TCP header length.")
        transport_bytes = raw(transport)
        pseudo_header = (
            ipaddress.IPv4Address(ipv4.src).packed
            + ipaddress.IPv4Address(ipv4.dst).packed
            + struct.pack("!BBH", 0, 6, len(transport_bytes))
        )
        tcp_checksum = int(transport.chksum or 0)
        tcp_checksum_valid = checksum(pseudo_header + transport_bytes) == 0
        if not tcp_checksum_valid:
            warnings.append("TCP checksum is invalid.")
        flag_bits = int(transport.flags)
        tcp_flags = [
            label
            for mask, label in (
                (0x01, "FIN"),
                (0x02, "SYN"),
                (0x04, "RST"),
                (0x08, "PSH"),
                (0x10, "ACK"),
                (0x20, "URG"),
                (0x40, "ECE"),
                (0x80, "CWR"),
            )
            if flag_bits & mask
        ]
        tcp_sequence = int(transport.seq)
        tcp_acknowledgment = int(transport.ack)
        source_port = int(transport.sport)
        destination_port = int(transport.dport)
        payload = raw(transport.payload)
    else:
        transport = packet[ICMP]
        protocol = "ICMP"
        transport_bytes = raw(transport)
        icmp_checksum = int(transport.chksum or 0)
        icmp_checksum_valid = checksum(transport_bytes) == 0
        if not icmp_checksum_valid:
            warnings.append("ICMP checksum is invalid.")
        icmp_type = int(transport.type)
        icmp_code = int(transport.code)
        icmp_identifier = int(transport.id)
        icmp_sequence = int(transport.seq)
        payload = raw(transport.payload)
        source_port = None
        destination_port = None

    payload_preview = payload.decode("utf-8", errors="replace")
    layer_stack = [layer.__name__ for layer in packet.layers()]

    return PacketDetails(
        source_ip=ipv4.src,
        destination_ip=ipv4.dst,
        protocol=protocol,
        ttl=int(ipv4.ttl),
        identification=int(ipv4.id),
        ip_header_length=header_length,
        total_length=ip_total_length,
        source_port=source_port,
        destination_port=destination_port,
        udp_length=udp_length,
        payload_length=len(payload),
        ipv4_checksum=f"0x{int(ipv4.chksum or 0):04x}",
        ipv4_checksum_valid=ip_checksum_valid,
        udp_checksum=f"0x{udp_checksum:04x}" if udp_checksum is not None else None,
        udp_checksum_valid=udp_checksum_valid,
        tcp_sequence=tcp_sequence,
        tcp_acknowledgment=tcp_acknowledgment,
        tcp_flags=tcp_flags,
        tcp_checksum=f"0x{tcp_checksum:04x}" if tcp_checksum is not None else None,
        tcp_checksum_valid=tcp_checksum_valid,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        icmp_identifier=icmp_identifier,
        icmp_sequence=icmp_sequence,
        icmp_checksum=f"0x{icmp_checksum:04x}" if icmp_checksum is not None else None,
        icmp_checksum_valid=icmp_checksum_valid,
        payload_preview=payload_preview,
        layer_stack=layer_stack,
        raw_packet_hex=packet_bytes.hex(),
        warnings=warnings,
    )
