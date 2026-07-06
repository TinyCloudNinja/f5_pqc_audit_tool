"""
Utility functions: logging setup, helpers, and retry logic.
"""
import logging
import re
import time
import functools
from datetime import datetime, timezone
from pathlib import Path


# ── Logging ────────────────────────────────────────────────────────────────────

class _MaskFilter(logging.Filter):
    """Remove passwords/tokens from log records.

    Patterns cover:
    - JSON-style  "password": "..."  and  "token": "..."
    - YAML-style  password: ...
    - HTTP header X-F5-Auth-Token: <value>
    - Query/form  password=<value>
    - Raw bearer  Bearer <token-like value>
    """
    _PATTERNS = [
        (re.compile(r'("password"\s*:\s*")[^"]*(")', re.I),         r'\g<1>***MASKED***\g<2>'),
        (re.compile(r'("token"\s*:\s*")[^"]*(")', re.I),            r'\g<1>***MASKED***\g<2>'),
        (re.compile(r"(password\s*:\s*['\"]?)[^\s'\"#,}]+", re.I), r'\g<1>***MASKED***'),
        (re.compile(r'(X-F5-Auth-Token\s*:\s*)\S+', re.I),         r'\g<1>***MASKED***'),
        (re.compile(r'(password=)[^\s&"\']+', re.I),                r'\g<1>***MASKED***'),
        (re.compile(r'(Bearer\s+)\S+', re.I),                       r'\g<1>***MASKED***'),
    ]

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        for pat, repl in self._PATTERNS:
            msg = pat.sub(repl, msg)
        record.msg = msg
        record.args = ()
        return True


class _ColorFormatter(logging.Formatter):
    """ANSI-colored console formatter."""
    RESET = "\x1b[0m"
    COLORS = {
        logging.DEBUG:    "\x1b[36m",
        logging.INFO:     "\x1b[32m",
        logging.WARNING:  "\x1b[33m",
        logging.ERROR:    "\x1b[31m",
        logging.CRITICAL: "\x1b[35m",
    }

    def format(self, record: logging.LogRecord) -> str:
        color = self.COLORS.get(record.levelno, self.RESET)
        record.levelname = f"{color}{record.levelname:<8}{self.RESET}"
        return super().format(record)


def setup_logging(verbose: bool, output_dir: str) -> logging.Logger:
    """Configure root logger for console + file output."""
    log_level = logging.DEBUG if verbose else logging.INFO
    logger = logging.getLogger("pqc_auditor")
    logger.setLevel(log_level)
    logger.handlers.clear()
    mask = _MaskFilter()

    ch = logging.StreamHandler()
    ch.setLevel(log_level)
    ch.setFormatter(_ColorFormatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S"))
    ch.addFilter(mask)
    logger.addHandler(ch)

    Path(output_dir).mkdir(mode=0o700, parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%dT%H%M%S")
    log_path = Path(output_dir) / f"PQC_audit_{ts}.log"
    fh = logging.FileHandler(log_path, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)-8s [%(name)s] %(message)s"
    ))
    fh.addFilter(mask)
    logger.addHandler(fh)

    return logger


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"pqc_auditor.{name}")


# ── Retry decorator ────────────────────────────────────────────────────────────

def retry(max_attempts: int = 3, base_delay: float = 2.0,
          exceptions: tuple = (Exception,)):
    """Exponential-backoff retry decorator."""
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            log = get_logger("retry")
            delay = base_delay
            for attempt in range(1, max_attempts + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as exc:
                    if attempt == max_attempts:
                        raise
                    log.warning(
                        "Attempt %d/%d failed (%s: %s). Retrying in %.1fs …",
                        attempt, max_attempts, type(exc).__name__, exc, delay
                    )
                    time.sleep(delay)
                    delay *= 2
        return wrapper
    return decorator


# ── Misc helpers ───────────────────────────────────────────────────────────────

def ensure_dir(path: str) -> Path:
    """Create a directory (and parents) with owner-only permissions (0o700).

    Crypto inventories and audit reports contain sensitive configuration
    data (cipher configs, cert subjects). Restricting access to the
    process owner prevents other local users from reading them on shared
    systems.
    """
    p = Path(path)
    p.mkdir(mode=0o700, parents=True, exist_ok=True)
    return p


def sanitize_filename(name: str) -> str:
    return re.sub(r'[^\w\-.]', '_', name).strip('_')


def iso_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tmos_is_unset(value) -> bool:
    """
    True when a TMOS REST string field is absent/empty/the literal sentinel
    "none" — TMOS represents an unset optional reference (cert, cipherGroup,
    chain, etc.) as the *string* "none", not JSON null, so a plain truthy
    check on these fields is wrong (`"none"` is truthy in Python).
    """
    return value is None or str(value).strip().lower() in ("", "none")
