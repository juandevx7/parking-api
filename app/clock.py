from datetime import datetime
from zoneinfo import ZoneInfo

# All timestamps use Brazilian local time, so the values shown in the API match
# the clock of whoever is operating the parking lot (Docker containers run in UTC).
LOCAL_TZ = ZoneInfo("America/Sao_Paulo")


def now_local() -> datetime:
    """Current local time (America/Sao_Paulo) as a naive datetime, without microseconds."""
    return datetime.now(LOCAL_TZ).replace(tzinfo=None, microsecond=0)


def now_local_iso() -> str:
    """Current local time formatted as ISO 8601 (e.g. 2026-11-22T15:30:00)."""
    return now_local().isoformat(timespec="seconds")
