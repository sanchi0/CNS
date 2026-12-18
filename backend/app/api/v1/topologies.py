from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import commit_or_raise, get_db_session
from app.models.topology import Topology
from app.schemas.topology import TopologyResponse, TopologyWrite

router = APIRouter(prefix="/topologies", tags=["topologies"])


def _serialized_graph(payload: TopologyWrite) -> tuple[list[dict], list[dict]]:
    return (
        [node.model_dump(mode="json") for node in payload.nodes],
        [edge.model_dump(mode="json") for edge in payload.edges],
    )


def _get_topology_or_404(session: Session, topology_id: int) -> Topology:
    topology = session.get(Topology, topology_id)
    if topology is None:
        raise HTTPException(status_code=404, detail="Topology not found.")
    return topology


@router.get("", response_model=list[TopologyResponse])
def list_topologies(session: Session = Depends(get_db_session)) -> list[Topology]:
    return list(session.scalars(select(Topology).order_by(Topology.updated_at.desc())))


@router.post("", response_model=TopologyResponse, status_code=status.HTTP_201_CREATED)
def create_topology(
    payload: TopologyWrite,
    session: Session = Depends(get_db_session),
) -> Topology:
    nodes, edges = _serialized_graph(payload)
    topology = Topology(name=payload.name, nodes=nodes, edges=edges)
    session.add(topology)
    commit_or_raise(session)
    session.refresh(topology)
    return topology


@router.get("/{topology_id}", response_model=TopologyResponse)
def get_topology(
    topology_id: int,
    session: Session = Depends(get_db_session),
) -> Topology:
    return _get_topology_or_404(session, topology_id)


@router.put("/{topology_id}", response_model=TopologyResponse)
def update_topology(
    topology_id: int,
    payload: TopologyWrite,
    session: Session = Depends(get_db_session),
) -> Topology:
    topology = _get_topology_or_404(session, topology_id)
    nodes, edges = _serialized_graph(payload)
    topology.name = payload.name
    topology.nodes = nodes
    topology.edges = edges
    commit_or_raise(session)
    session.refresh(topology)
    return topology


@router.delete("/{topology_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_topology(
    topology_id: int,
    session: Session = Depends(get_db_session),
) -> Response:
    topology = _get_topology_or_404(session, topology_id)
    session.delete(topology)
    commit_or_raise(session)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
