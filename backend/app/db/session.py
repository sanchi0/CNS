from collections.abc import Generator
from functools import lru_cache

from fastapi import HTTPException
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.db.base import Base
from app.core.settings import settings


@lru_cache
def _session_factory(database_url: str) -> sessionmaker[Session]:
    engine = create_engine(
        database_url,
        pool_pre_ping=True,
        connect_args=(
            {"check_same_thread": False}
            if database_url.startswith("sqlite:")
            else {}
        ),
    )
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db_session() -> Generator[Session, None, None]:
    session = _session_factory(settings.database_url)()
    try:
        session.execute(text("SELECT 1"))
        yield session
    except OperationalError as error:
        raise HTTPException(
            status_code=503,
            detail="Database is unavailable. Check NETSEC_DATABASE_URL and database availability.",
        ) from error
    finally:
        session.close()


def commit_or_raise(session: Session) -> None:
    try:
        session.commit()
    except OperationalError as error:
        session.rollback()
        raise HTTPException(
            status_code=503,
            detail="Database is unavailable. Check NETSEC_DATABASE_URL and database availability.",
        ) from error


def create_schema() -> None:
    import app.models.topology
    import app.models.simulation

    Base.metadata.create_all(_session_factory(settings.database_url).kw["bind"])
