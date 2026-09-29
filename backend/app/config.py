"""Application settings.

Settings come from (highest priority first): environment variables, then `backend/.env`,
then the defaults below. Keeping configuration out of the code means secrets such as API
keys never end up in git.
"""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

from app import __version__

# backend/ folder, found relative to this file so it works from any working directory.
BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """All tunable settings. Environment variables use the THREATLENS_ prefix."""

    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_prefix="THREATLENS_",
        extra="ignore",
    )

    app_name: str = "ThreatLens"
    version: str = __version__
    data_dir: Path = BACKEND_DIR / "data"
    log_level: str = "INFO"
    # The Vite dev server. Only these origins may call the API from a browser.
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    job_workers: int = 2

    def model_post_init(self, __context: object) -> None:
        # A relative data_dir (e.g. "data" in .env) is relative to backend/, not the shell's cwd.
        if not self.data_dir.is_absolute():
            self.data_dir = BACKEND_DIR / self.data_dir

    @property
    def db_path(self) -> Path:
        return self.data_dir / "threatlens.db"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    def ensure_dirs(self) -> None:
        """Create the git-ignored data folders on first run."""
        for sub in ("uploads", "datasets", "models", "reports", "logs"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    """Return one shared Settings object (read once, reused everywhere)."""
    return Settings()
