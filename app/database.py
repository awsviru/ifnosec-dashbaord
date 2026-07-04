"""Database engine/session + app settings."""
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "postgresql+psycopg2://aegis:aegis@localhost:5432/aegisgrid"
    jwt_secret: str = "change-me-in-prod"          # load from env / secrets manager
    jwt_expiry_minutes: int = 60
    credential_master_key: str = ""                # KMS-wrapped key for integration creds
    scheduler_interval_seconds: int = 300          # how often the monitor loop wakes up

    class Config:
        env_file = ".env"


settings = Settings()

engine = create_engine(settings.database_url, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
