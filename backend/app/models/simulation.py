from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Integer, JSON, LargeBinary, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class SimulationRun(Base):
    __tablename__ = "simulation_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    topology_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    source_device_id: Mapped[str] = mapped_column(String(100), nullable=False)
    destination_device_id: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    message: Mapped[str] = mapped_column(String(240), nullable=False)
    packet: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    trace: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    raw_packet: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
