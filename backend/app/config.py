from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="", extra="ignore")

    oidc_issuer: str
    oidc_audience: str
    oidc_jwks_url: str
    mongodb_uri: str
    mongodb_database: str = "app_flame"
    oidc_algorithms: str = "RS256"


@lru_cache
def get_settings() -> Settings:
    return Settings()
