import math
from datetime import datetime
from fastapi import HTTPException, status

from app.clock import LOCAL_TZ, now_local
from app.config import settings
from app.models import ParkingRecord


def process_vehicle_checkout(record: ParkingRecord, exit_time_str: str | None) -> None:
    """
    Calculate stay duration and total parking fee when checking out a vehicle.
    Mutates the provided ParkingRecord instance in place before persistence.

    Business Rules:
    1. A ticket can only be checked out once (prevents double-billing).
    2. If `exit_time_str` is omitted/None, current local time (America/Sao_Paulo) is used.
    3. Exit timestamp cannot precede the recorded entry timestamp.
    4. Billing is calculated per started hour (ceiling rounding), with a 1-hour minimum,
       using `settings.HOURLY_RATE` loaded from environment configuration.
    """
    if record.exit_time is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vehicle checkout has already been recorded for this ticket.",
        )

    entry_dt = datetime.fromisoformat(record.entry_time)

    # Parse explicit ISO timestamp if provided; otherwise default to current server clock
    if exit_time_str:
        try:
            exit_dt = datetime.fromisoformat(exit_time_str)
            # Timestamps sent with an offset (e.g. "Z" or "-03:00") are converted to local time
            if exit_dt.tzinfo is not None:
                exit_dt = exit_dt.astimezone(LOCAL_TZ).replace(tzinfo=None)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid timestamp format. Expected ISO 8601 (e.g., 2026-11-21T18:30:00).",
            )
    else:
        exit_dt = now_local()

    if exit_dt < entry_dt:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Exit timestamp cannot be earlier than entry timestamp.",
        )

    # Compute elapsed time in seconds and apply ceiling rounding for minutes and billable hours
    elapsed_seconds = (exit_dt - entry_dt).total_seconds()
    billed_minutes = max(1, math.ceil(elapsed_seconds / 60))
    billed_hours = max(1, math.ceil(billed_minutes / 60))

    record.exit_time = exit_dt.isoformat(timespec="seconds")
    record.duration_minutes = billed_minutes
    record.total_fee = round(billed_hours * settings.HOURLY_RATE, 2)
