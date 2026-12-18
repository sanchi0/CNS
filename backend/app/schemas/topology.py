from datetime import datetime
from ipaddress import IPv4Address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DeviceType = Literal["pc", "router", "switch", "server", "firewall"]
ConnectionType = Literal[
    "automatic",
    "copper-straight-through",
    "copper-crossover",
    "fiber",
    "console",
]


class NodePosition(BaseModel):
    x: float = Field(ge=-100000, le=100000)
    y: float = Field(ge=-100000, le=100000)


class DeviceData(BaseModel):
    label: str = Field(min_length=1, max_length=80)
    deviceType: DeviceType
    ipAddress: IPv4Address | None = None
    firewallPolicy: Literal["allow", "deny"] = "deny"

    @field_validator("label")
    @classmethod
    def label_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Device label cannot be blank.")
        return value.strip()


class TopologyNode(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = Field(min_length=1, max_length=100)
    position: NodePosition
    data: DeviceData


class TopologyEdge(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = Field(min_length=1, max_length=150)
    source: str = Field(min_length=1, max_length=100)
    target: str = Field(min_length=1, max_length=100)
    sourceHandle: str | None = None
    targetHandle: str | None = None
    connectionType: ConnectionType = "automatic"


class TopologyWrite(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    nodes: list[TopologyNode] = Field(max_length=500)
    edges: list[TopologyEdge] = Field(max_length=1000)

    @field_validator("name")
    @classmethod
    def name_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Topology name cannot be blank.")
        return value.strip()

    @model_validator(mode="after")
    def validate_graph(self) -> "TopologyWrite":
        node_ids = [node.id for node in self.nodes]
        if len(node_ids) != len(set(node_ids)):
            raise ValueError("Device IDs must be unique within a topology.")

        configured_ips = [
            node.data.ipAddress for node in self.nodes if node.data.ipAddress is not None
        ]
        if len(configured_ips) != len(set(configured_ips)):
            raise ValueError("Each device must have a unique IPv4 address.")

        known_ids = set(node_ids)
        edge_ids: set[str] = set()
        for edge in self.edges:
            if edge.id in edge_ids:
                raise ValueError("Connection IDs must be unique within a topology.")
            edge_ids.add(edge.id)
            if edge.source not in known_ids or edge.target not in known_ids:
                raise ValueError("Connections must reference devices in this topology.")
            if edge.source == edge.target:
                raise ValueError("A device cannot be connected to itself.")
        return self


class TopologyResponse(BaseModel):
    id: int
    name: str
    nodes: list[TopologyNode]
    edges: list[TopologyEdge]
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)
