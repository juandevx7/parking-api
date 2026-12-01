from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Centralized application configuration loaded from environment variables / .env file.
    Secrets (JWT key and seed passwords) have NO default values in the source code:
    the application refuses to start if they are not provided by the environment.
    """
    APP_TITLE: str = "parking-api"
    HOURLY_RATE: float = 10.00

    # Cryptographic settings for JWT token issuance and verification
    JWT_SECRET: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Comma-separated list of allowed origins for CORS policy ("*" is rejected)
    CORS_ORIGINS: str = "https://localhost"

    # General limit: maximum requests per client IP within a 60-second window
    RATE_LIMIT_PER_MINUTE: int = 60

    # Login brute-force protection: failed attempts allowed per IP within the window
    LOGIN_MAX_ATTEMPTS: int = 5
    LOGIN_WINDOW_SECONDS: int = 60

    # Only trust the X-Real-IP header when the API is reachable exclusively through
    # Nginx Proxy Manager (which overwrites it). When port 8000 is published
    # directly, clients could forge this header to bypass rate limiting.
    TRUST_PROXY_HEADERS: bool = False

    # Seed accounts created on first startup (no defaults: must come from .env)
    SEED_ADMIN_USER: str
    SEED_ADMIN_PASS: str
    SEED_OPERATOR1_USER: str
    SEED_OPERATOR1_PASS: str
    SEED_OPERATOR2_USER: str
    SEED_OPERATOR2_PASS: str

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @field_validator("JWT_SECRET")
    @classmethod
    def validate_jwt_secret(cls, value: str) -> str:
        """Refuse weak or placeholder signing keys (HS256 needs at least 32 bytes)."""
        if len(value) < 32 or value.lower().startswith(("troque", "change")):
            raise ValueError(
                "JWT_SECRET is missing or weak. Generate one with: "
                "python -c \"import secrets; print(secrets.token_hex(32))\""
            )
        return value

    @field_validator("CORS_ORIGINS")
    @classmethod
    def validate_cors(cls, value: str) -> str:
        if "*" in value:
            raise ValueError("CORS_ORIGINS cannot contain '*'. List the allowed origins explicitly.")
        return value

    @property
    def cors_origins_list(self) -> list[str]:
        """Parse comma-separated CORS_ORIGINS string into a clean list of origins."""
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]


settings = Settings()
