import os
from typing import Generator
from sqlmodel import SQLModel, create_engine, Session, select

from app.config import settings

DATA_DIR = "data"
os.makedirs(DATA_DIR, exist_ok=True)

DATABASE_URL = f"sqlite:///./{DATA_DIR}/parking.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)


def init_db() -> None:
    """
    Create database tables and seed initial RBAC accounts (`admin`, `operator1`, `operator2`)
    if the `users` table is empty. This guarantees a reproducible environment for testing
    authentication, RBAC, and cross-user BOLA isolation right after container startup.
    """
    from app.auth import hash_password
    from app.models import User, UserRole

    SQLModel.metadata.create_all(engine)

    with Session(engine) as session:
        existing_user = session.exec(select(User)).first()
        if existing_user is None:
            seed_users = [
                User(
                    username=settings.SEED_ADMIN_USER,
                    full_name="Administrador",
                    role=UserRole.ADMIN,
                    hashed_password=hash_password(settings.SEED_ADMIN_PASS),
                ),
                User(
                    username=settings.SEED_OPERATOR1_USER,
                    full_name="Operador 1",
                    role=UserRole.USER,
                    hashed_password=hash_password(settings.SEED_OPERATOR1_PASS),
                ),
                User(
                    username=settings.SEED_OPERATOR2_USER,
                    full_name="Operador 2",
                    role=UserRole.USER,
                    hashed_password=hash_password(settings.SEED_OPERATOR2_PASS),
                ),
            ]
            session.add_all(seed_users)
            session.commit()


def get_session() -> Generator[Session, None, None]:
    """Yield a scoped SQLModel database session per HTTP request."""
    with Session(engine) as session:
        yield session
