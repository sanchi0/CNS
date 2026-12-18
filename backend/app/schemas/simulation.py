from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class SimulationRequest(BaseModel):
    topology_id: int = Field(gt=0)
    source_device_id: str = Field(min_length=1, max_length=100)
    destination_device_id: str = Field(min_length=1, max_length=100)
    protocol: Literal["UDP", "TCP", "ICMP"] = "UDP"
    source_port: int = Field(default=49152, ge=1, le=65535)
    destination_port: int = Field(default=9000, ge=1, le=65535)
    payload: str = Field(default="", max_length=1200)
    retain_packet: bool = False


class PacketSummary(BaseModel):
    version: int = 4
    protocol: Literal["UDP", "TCP", "ICMP"] = "UDP"
    source_ip: str
    destination_ip: str
    source_port: int | None = None
    destination_port: int | None = None
    udp_checksum: int | None = None
    total_length: int
    payload_length: int
    ttl: int
    identification: int
    header_checksum: int
    raw_packet_hex: str | None = None
    tcp_sequence: int | None = None
    tcp_acknowledgment: int | None = None
    tcp_flags: list[str] = Field(default_factory=list)
    tcp_checksum: int | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    icmp_identifier: int | None = None
    icmp_sequence: int | None = None
    icmp_checksum: int | None = None


class SimulationEvent(BaseModel):
    hop: int
    device_id: str
    device_name: str
    device_type: str
    action: Literal["originated", "forwarded", "delivered", "blocked", "dropped"]
    remaining_ttl: int
    detail: str
    packet_index: int | None = None


class SimulationResponse(BaseModel):
    simulation_id: UUID
    topology_id: int
    source_device_id: str
    destination_device_id: str
    status: Literal["delivered", "blocked", "unreachable", "ttl_expired"]
    message: str
    packet: PacketSummary
    trace: list[SimulationEvent]
    handshake: list[PacketSummary] = Field(default_factory=list)
    exchange: list[PacketSummary] = Field(default_factory=list)
    payload_retained: bool
    created_at: datetime
