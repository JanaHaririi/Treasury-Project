"""One-line logs to terminal and runtime/logs/<program>.log."""
import logging
from pathlib import Path

from .config import LOG_DIR


def get_logger(program: str) -> logging.Logger:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"treasury.{program}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if logger.handlers:
        return logger
    fmt = logging.Formatter(f"{program:<8s} %(asctime)s  %(message)s", "%H:%M:%S")
    stream = logging.StreamHandler()
    stream.setFormatter(fmt)
    file_handler = logging.FileHandler(Path(LOG_DIR) / f"{program}.log", encoding="utf-8")
    file_handler.setFormatter(fmt)
    logger.addHandler(stream)
    logger.addHandler(file_handler)
    return logger


def short(value) -> str:
    """First 8 hex digits of a value, to print next to a check."""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return format(value, "x")[:8]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()[:8]
    return str(value)[:8]


def log_check(logger: logging.Logger, event: str, check: str, ok: bool, **values) -> bool:
    """Log one check with its values and return ok, so the caller can reject on False.

    Example: log_check(logger, "login M1", "g^z = R*X^e", ok, R=R, e=e, z=z)
    prints:  login M1: R=3f9a51c0 e=b21c07de z=77d0e912 g^z = R*X^e: OK
    """
    shown = " ".join(f"{name}={short(v)}" for name, v in values.items())
    details = " ".join(part for part in (shown, check) if part)
    logger.info("%s: %s: %s", event, details, "OK" if ok else "FAILED")
    return ok