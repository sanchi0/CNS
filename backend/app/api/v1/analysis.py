from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import get_db_session
from app.models.simulation import SimulationRun
from app.packet_analysis.scapy_analyzer import (
    PacketAnalysisError,
    analyze_with_scapy,
)
from app.packet_analysis.tshark_analyzer import (
    TsharkUnavailableError,
    analyze_with_tshark,
)
from app.schemas.analysis import (
    AnalysisEngine,
    PacketAnalysisResponse,
    RetainedSimulationSummary,
)

router = APIRouter(prefix="/analysis", tags=["packet analysis"])


@router.get("/simulations", response_model=list[RetainedSimulationSummary])
def list_retained_simulations(
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    session: Session = Depends(get_db_session),
) -> list[RetainedSimulationSummary]:
    runs = session.scalars(
        select(SimulationRun)
        .where(SimulationRun.raw_packet.is_not(None))
        .order_by(SimulationRun.created_at.desc())
        .limit(limit)
    )
    return [
        RetainedSimulationSummary(
            simulation_id=run.id,
            topology_id=run.topology_id,
            source_device_id=run.source_device_id,
            destination_device_id=run.destination_device_id,
            protocol=run.packet.get("protocol", "UDP"),
            packet_count=(
                len(run.packet.get("handshake", []))
                if run.packet.get("protocol") == "TCP"
                else len(run.packet.get("exchange", []))
                if run.packet.get("protocol") == "ICMP"
                else 1
            ),
            status=run.status,
            created_at=run.created_at,
        )
        for run in runs
    ]


@router.get(
    "/simulations/{simulation_id}",
    response_model=PacketAnalysisResponse,
)
def analyze_simulation(
    simulation_id: UUID,
    engine: AnalysisEngine = Query(default="scapy"),
    packet_index: Annotated[int, Query(ge=0, le=2)] = 0,
    session: Session = Depends(get_db_session),
) -> PacketAnalysisResponse:
    run = session.get(SimulationRun, str(simulation_id))
    if run is None:
        raise HTTPException(status_code=404, detail="Simulation run not found.")
    if run.raw_packet is None:
        raise HTTPException(
            status_code=409,
            detail="Packet bytes were not retained. Rerun the simulation with packet retention enabled.",
        )

    protocol = run.packet.get("protocol", "UDP")
    if protocol in {"TCP", "ICMP"}:
        packet_collection = (
            run.packet.get("handshake", [])
            if protocol == "TCP"
            else run.packet.get("exchange", [])
        )
        if packet_index >= len(packet_collection):
            raise HTTPException(
                status_code=404,
                detail=f"{protocol} packet at the requested index was not retained.",
            )
        raw_packet_hex = packet_collection[packet_index].get("raw_packet_hex")
        if raw_packet_hex is None:
            raise HTTPException(
                status_code=409,
                detail=f"{protocol} packet bytes were not retained.",
            )
        packet_bytes = bytes.fromhex(raw_packet_hex)
    else:
        if packet_index != 0:
            raise HTTPException(
                status_code=422,
                detail="UDP simulations contain only packet index 0.",
            )
        packet_bytes = run.raw_packet

    try:
        packet = (
            analyze_with_scapy(packet_bytes)
            if engine == "scapy"
            else analyze_with_tshark(packet_bytes)
        )
    except TsharkUnavailableError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except PacketAnalysisError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error

    return PacketAnalysisResponse(
        simulation_id=UUID(run.id),
        topology_id=run.topology_id,
        analyzer=engine,
        analyzed_at=datetime.now(timezone.utc),
        packet_index=packet_index,
        packet=packet,
    )
