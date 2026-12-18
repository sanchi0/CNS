from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

AnalysisEngine = Literal["scapy", "tshark"]


class PacketDetails(BaseModel):
    source_ip: str
    destination_ip: str
    protocol: str
    ttl: int
    identification: int
    ip_header_length: int
    total_length: int
    source_port: int | None = None
    destination_port: int | None = None
    udp_length: int | None = None
    payload_length: int
    ipv4_checksum: str
    ipv4_checksum_valid: bool
    udp_checksum: str | None = None
    udp_checksum_valid: bool | None
    tcp_sequence: int | None = None
    tcp_acknowledgment: int | None = None
    tcp_flags: list[str] = Field(default_factory=list)
    tcp_checksum: str | None = None
    tcp_checksum_valid: bool | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    icmp_identifier: int | None = None
    icmp_sequence: int | None = None
    icmp_checksum: str | None = None
    icmp_checksum_valid: bool | None = None
    payload_preview: str
    layer_stack: list[str]
    raw_packet_hex: str
    warnings: list[str]


class PacketAnalysisResponse(BaseModel):
    simulation_id: UUID
    topology_id: int
    analyzer: AnalysisEngine
    analyzed_at: datetime
    packet_index: int = 0
    packet: PacketDetails


class RetainedSimulationSummary(BaseModel):
    simulation_id: UUID
    topology_id: int
    source_device_id: str
    destination_device_id: str
    protocol: str = "UDP"
    packet_count: int = 1
    status: str
    created_at: datetime
