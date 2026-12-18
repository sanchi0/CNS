from datetime import timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db.session import commit_or_raise, get_db_session
from app.models.simulation import SimulationRun
from app.models.topology import Topology
from app.schemas.simulation import (
    PacketSummary,
    SimulationRequest,
    SimulationResponse,
)
from app.simulation.engine import (
    SimulationInputError,
    simulate_icmp_echo,
    simulate_tcp_handshake,
    simulate_udp,
)

router = APIRouter(prefix="/simulations", tags=["simulations"])


def _response_from_run(run: SimulationRun) -> SimulationResponse:
    packet = PacketSummary.model_validate(run.packet)
    packet.raw_packet_hex = run.raw_packet.hex() if run.raw_packet is not None else None
    handshake = [
        PacketSummary.model_validate(segment)
        for segment in run.packet.get("handshake", [])
    ]
    exchange = [
        PacketSummary.model_validate(packet)
        for packet in run.packet.get("exchange", [])
    ]
    created_at = run.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)

    return SimulationResponse(
        simulation_id=UUID(run.id),
        topology_id=run.topology_id,
        source_device_id=run.source_device_id,
        destination_device_id=run.destination_device_id,
        status=run.status,
        message=run.message,
        packet=packet,
        trace=run.trace,
        handshake=handshake,
        exchange=exchange,
        payload_retained=run.raw_packet is not None,
        created_at=created_at,
    )


@router.post("/transmit", response_model=SimulationResponse, status_code=status.HTTP_201_CREATED)
def transmit_packet(
    payload: SimulationRequest,
    session: Session = Depends(get_db_session),
) -> SimulationResponse:
    topology = session.get(Topology, payload.topology_id)
    if topology is None:
        raise HTTPException(status_code=404, detail="Topology not found.")

    try:
        if payload.protocol == "TCP":
            result = simulate_tcp_handshake(topology, payload)
        elif payload.protocol == "ICMP":
            result = simulate_icmp_echo(topology, payload)
        else:
            result = simulate_udp(topology, payload)
    except SimulationInputError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error

    packet_metadata = result.packet.model_dump(exclude={"raw_packet_hex"})
    if result.handshake is not None:
        packet_metadata["handshake"] = [
            segment.model_dump(
                exclude=set() if payload.retain_packet else {"raw_packet_hex"}
            )
            for segment in result.handshake
        ]
    if result.exchange is not None:
        packet_metadata["exchange"] = [
            packet.model_dump(
                exclude=set() if payload.retain_packet else {"raw_packet_hex"}
            )
            for packet in result.exchange
        ]
    run = SimulationRun(
        id=str(result.simulation_id),
        topology_id=topology.id,
        source_device_id=payload.source_device_id,
        destination_device_id=payload.destination_device_id,
        status=result.status,
        message=result.message,
        packet=packet_metadata,
        trace=[event.model_dump(mode="json") for event in result.trace],
        raw_packet=result.raw_packet if payload.retain_packet else None,
    )
    session.add(run)
    commit_or_raise(session)
    session.refresh(run)
    response = _response_from_run(run)
    response.packet.raw_packet_hex = result.packet.raw_packet_hex
    response.handshake = result.handshake or []
    response.exchange = result.exchange or []
    return response


@router.get("/{simulation_id}", response_model=SimulationResponse)
def get_simulation(
    simulation_id: UUID,
    session: Session = Depends(get_db_session),
) -> SimulationResponse:
    run = session.get(SimulationRun, str(simulation_id))
    if run is None:
        raise HTTPException(status_code=404, detail="Simulation run not found.")
    return _response_from_run(run)
