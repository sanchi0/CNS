from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.db.session import create_schema
from app.api.v1.health import router as health_router
from app.api.v1.analysis import router as analysis_router
from app.api.v1.simulations import router as simulations_router
from app.api.v1.tls import router as tls_router
from app.api.v1.topologies import router as topologies_router
from app.core.settings import settings

@asynccontextmanager
async def lifespan(_: FastAPI):
    if settings.database_url.startswith("sqlite:"):
        create_schema()
    yield


app = FastAPI(title=settings.app_name, version=settings.app_version, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_origin],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type"],
)

app.include_router(health_router, prefix="/api/v1")
app.include_router(analysis_router, prefix="/api/v1")
app.include_router(topologies_router, prefix="/api/v1")
app.include_router(simulations_router, prefix="/api/v1")
app.include_router(tls_router, prefix="/api/v1")
