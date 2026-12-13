"""Logging configuration for tlswaf."""

from __future__ import annotations

import logging
import sys
from typing import TextIO

_LOGGER_NAME = "tlswaf"


class RedactionFilter(logging.Filter):
    """Best-effort redaction filter for sensitive log fields."""

    SENSITIVE_TOKENS = ("password", "secret", "token", "apikey", "api_key", "authorization")

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        lower = msg.lower()
        for token in self.SENSITIVE_TOKENS:
            if token + "=" in lower or token + ":" in lower:
                # Do not mutate arbitrarily; mark record as redacted hint.
                record.msg = _redact_message(str(record.msg))
                record.args = ()
                break
        return True


def _redact_message(message: str) -> str:
    """Redact obvious key=value secret patterns from a message."""
    parts = message.split()
    redacted: list[str] = []
    for part in parts:
        lower = part.lower()
        if any(token in lower for token in RedactionFilter.SENSITIVE_TOKENS) and "=" in part:
            key = part.split("=", 1)[0]
            redacted.append(f"{key}=[REDACTED]")
        else:
            redacted.append(part)
    return " ".join(redacted)


def setup_logging(
    *,
    verbose: bool = False,
    debug: bool = False,
    quiet: bool = False,
    stream: TextIO | None = None,
) -> logging.Logger:
    """Configure and return the package logger."""
    logger = logging.getLogger(_LOGGER_NAME)
    logger.handlers.clear()
    logger.propagate = False

    if quiet:
        level = logging.ERROR
    elif debug:
        level = logging.DEBUG
    elif verbose:
        level = logging.INFO
    else:
        level = logging.WARNING

    logger.setLevel(level)
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setLevel(level)
    formatter = logging.Formatter(
        fmt="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
    handler.setFormatter(formatter)
    handler.addFilter(RedactionFilter())
    logger.addHandler(handler)
    return logger


def get_logger() -> logging.Logger:
    """Return the package logger."""
    return logging.getLogger(_LOGGER_NAME)
