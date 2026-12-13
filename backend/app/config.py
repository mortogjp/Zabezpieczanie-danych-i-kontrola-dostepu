from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """App settings loaded from the .env file."""

    model_config = SettingsConfigDict(env_file=".env")

    JWT_SECRET: str
    JWT_ALG: str = "HS256"
    ACCESS_TTL_MIN: int = 10
    REFRESH_TTL_DAYS: int = 7
    COOKIE_SECURE: bool = True
    DATABASE_URL: str = "sqlite:///./app.db"

    # Brute-force protection
    LOGIN_RATE_LIMIT: str = "10/minute"
    REGISTER_RATE_LIMIT: str = "3/minute"
    MAX_FAILED_LOGINS: int = 5
    LOCKOUT_MINUTES: int = 15


settings = Settings()

if len(settings.JWT_SECRET) < 32 or settings.JWT_SECRET == "CHANGE_ME":
    raise RuntimeError("JWT_SECRET in .env is missing or too short (min. 32 chars).")
