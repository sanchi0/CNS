from fastapi import APIRouter
from pydantic import BaseModel

from app.core.settings import settings

router = APIRouter()


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str


@router.get("/health", response_model=HealthResponse, tags=["health"])
def get_health() -> HealthResponse:
    return HealthResponse(status="ok", service="api", version=settings.app_version)
