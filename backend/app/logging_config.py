"""Logging to the console and to a rotating file.

The file is `backend/data/logs/threatlens.log`. "Rotating" means that when it reaches 2 MB it
is renamed to threatlens.log.1 and a new file starts, keeping at most 5 old files, so logs can
never fill the disk.
"""

import logging
from logging.handlers import RotatingFileHandler

from app.config import get_settings

_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"


def setup_logging() -> None:
    """Attach console + rotating file handlers to the 'threatlens' logger (once)."""
    settings = get_settings()
    settings.log_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("threatlens")
    if logger.handlers:  # already configured (e.g. uvicorn --reload or tests)
        return
    logger.setLevel(settings.log_level.upper())

    file_handler = RotatingFileHandler(
        settings.log_dir / "threatlens.log", maxBytes=2_000_000, backupCount=5, encoding="utf-8"
    )
    file_handler.setFormatter(logging.Formatter(_FORMAT))
    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter(_FORMAT))

    logger.addHandler(file_handler)
    logger.addHandler(console)
