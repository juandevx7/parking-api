import re
from enum import Enum
from typing import Optional

from pydantic import field_validator, model_validator
from sqlmodel import Field, SQLModel

from app.clock import now_local_iso

# Brazilian license plate: old format (ABC1234) or Mercosul format (ABC1D23)
PLATE_PATTERN = re.compile(r"^[A-Z]{3}[0-9][A-Z0-9][0-9]{2}$")


def normalize_plate(value: str) -> str:
    """Uppercase the plate, remove hyphens/spaces and validate the Brazilian format."""
    plate = value.replace("-", "").replace(" ", "").upper()
    if not PLATE_PATTERN.fullmatch(plate):
        raise ValueError("Invalid license plate. Expected format ABC1234 or ABC1D23.")
    return plate


class UserRole(str, Enum):
    """
    Role-Based Access Control (RBAC) privilege levels:
    - ADMIN: Global visibility and management across all users and parking records.
    - USER: Standard parking attendant restricted strictly to their own created records.
    """
    ADMIN = "admin"
    USER = "user"


class UserBase(SQLModel):
    """Shared user attributes exposed safely in API responses."""
    username: str = Field(min_length=3, max_length=30, unique=True, index=True)
    full_name: str = Field(min_length=2, max_length=80)
    role: UserRole = Field(default=UserRole.USER)


class User(UserBase, table=True):
    """
    Database entity storing system users and their salted bcrypt password hashes.
    Plaintext passwords are never persisted.
    """
    __tablename__ = "users"

    id: Optional[int] = Field(default=None, primary_key=True)
    hashed_password: str


class UserCreate(SQLModel):
    """
    Public registration payload (POST /users).
    Intentionally excludes the `role` field to prevent Mass Assignment / Privilege
    Escalation attacks where a client self-assigns `admin` privileges.
    """
    username: str = Field(min_length=3, max_length=30, schema_extra={"examples": ["operator3"]})
    full_name: str = Field(min_length=2, max_length=80, schema_extra={"examples": ["Carlos Silva"]})
    password: str = Field(min_length=6, max_length=72, schema_extra={"examples": ["StrongPass@123"]})

    @field_validator("password")
    @classmethod
    def validate_password_bytes(cls, value: str) -> str:
        """bcrypt only accepts up to 72 bytes; accented characters use 2+ bytes in UTF-8."""
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password is too long (maximum 72 bytes).")
        return value


class UserPublic(UserBase):
    """Response schema that strips `hashed_password` before serializing user data."""
    id: int


class Token(SQLModel):
    """OAuth2-compatible Bearer token response returned upon successful authentication."""
    access_token: str
    token_type: str = "bearer"


class ParkingRecordBase(SQLModel):
    """
    Shared validation schema representing core vehicle attributes.
    Enforces strict input boundaries via Pydantic/SQLModel Field constraints.
    """
    license_plate: str = Field(
        min_length=7,
        max_length=8,
        index=True,
        description="Vehicle license plate (ABC1234 or ABC1D23). Stored uppercase without hyphen.",
        schema_extra={"examples": ["ABC1D23"]},
    )
    model: str = Field(
        min_length=2,
        max_length=50,
        description="Vehicle model name.",
        schema_extra={"examples": ["Chevrolet Onix"]},
    )
    color: str = Field(
        min_length=3,
        max_length=30,
        description="Primary vehicle color.",
        schema_extra={"examples": ["Prata"]},
    )

    @field_validator("license_plate")
    @classmethod
    def validate_plate(cls, value: str) -> str:
        return normalize_plate(value)


class ParkingRecord(ParkingRecordBase, table=True):
    """
    Database entity mapped to 'parking_records'.
    Includes `owner_id` foreign key to enforce object-level ownership (BOLA mitigation).
    """
    __tablename__ = "parking_records"

    id: Optional[int] = Field(default=None, primary_key=True)
    entry_time: str = Field(
        default_factory=now_local_iso,
        description="ISO 8601 timestamp (America/Sao_Paulo) recorded automatically upon vehicle entry.",
    )
    exit_time: Optional[str] = Field(
        default=None,
        description="ISO 8601 timestamp recorded upon vehicle checkout. Null while parked.",
    )
    duration_minutes: Optional[int] = Field(
        default=None,
        description="Total stay duration in minutes, rounded up to the nearest minute.",
    )
    total_fee: Optional[float] = Field(
        default=None,
        description="Calculated parking fee based on hourly billing rules.",
    )
    owner_id: int = Field(
        foreign_key="users.id",
        index=True,
        description="ID of the operator who registered this vehicle entry.",
    )


class ParkingRecordPublic(SQLModel):
    """
    Response schema for parking records (OWASP API3 - Broken Object Property Level
    Authorization). Explicitly lists the fields returned to clients, so internal
    columns such as `owner_id` are never exposed in API responses.
    """
    id: int
    license_plate: str
    model: str
    color: str
    entry_time: str
    exit_time: Optional[str] = None
    duration_minutes: Optional[int] = None
    total_fee: Optional[float] = None


class ParkingRecordCreate(ParkingRecordBase):
    """
    Input payload schema for POST /records.
    Excludes `owner_id`, timestamps, and fees so clients cannot spoof ownership or billing.
    """
    pass


class ParkingRecordUpdate(SQLModel):
    """
    Partial update payload schema for PATCH /records/{id}.
    All fields are optional so clients can update specific attributes or trigger
    vehicle checkout without resending the entire resource.
    """
    license_plate: Optional[str] = Field(default=None, min_length=7, max_length=8)
    model: Optional[str] = Field(default=None, min_length=2, max_length=50)
    color: Optional[str] = Field(default=None, min_length=3, max_length=30)
    exit_time: Optional[str] = Field(
        default=None,
        description="Explicit ISO 8601 checkout timestamp, or null to use current server time.",
        schema_extra={"examples": ["2026-11-21T18:30:00"]},
    )

    @field_validator("license_plate")
    @classmethod
    def validate_plate(cls, value: Optional[str]) -> Optional[str]:
        return normalize_plate(value) if value is not None else None

    @model_validator(mode="after")
    def reject_null_required_fields(self):
        """
        `license_plate`, `model` and `color` are mandatory columns: sending them as null
        must return 422 instead of breaking the database (500). Only `exit_time`
        accepts null, meaning "check out now".
        """
        for field in ("license_plate", "model", "color"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"'{field}' cannot be null.")
        return self
