from contextlib import asynccontextmanager
from typing import Optional
from fastapi import FastAPI, Depends, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import Session, select

from app.auth import (
    create_access_token,
    enforce_record_ownership,
    get_current_user,
    hash_password,
    require_admin,
    verify_password,
)
from app.config import settings
from app.database import get_session, init_db
from app.middleware import (
    SecurityAndRateLimitMiddleware,
    audit_logger,
    get_client_ip,
    login_limiter,
)
from app.models import (
    ParkingRecord,
    ParkingRecordCreate,
    ParkingRecordPublic,
    ParkingRecordUpdate,
    Token,
    User,
    UserCreate,
    UserPublic,
    UserRole,
)
from app.service import process_vehicle_checkout


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize SQLite schema and seed default RBAC accounts on startup."""
    init_db()
    yield


app = FastAPI(
    title=settings.APP_TITLE,
    description=(
        "Secured RESTful API for parking lot management featuring JWT authentication, "
        "RBAC (admin/user), BOLA object-ownership isolation, rate limiting, and audit logging."
    ),
    version="2.0.0",
    lifespan=lifespan,
)

# Register perimeter rate-limiting, audit logging, and security headers middleware
app.add_middleware(SecurityAndRateLimitMiddleware)

# Restrict cross-origin browser requests strictly to configured origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """
    Generic error response for unexpected failures: the stack trace is written only to
    the server log and never returned to the client (OWASP API8 - Security Misconfiguration).
    """
    audit_logger.error(
        f"UNHANDLED_ERROR | method={request.method} | path={request.url.path} | "
        f"error={type(exc).__name__}",
        exc_info=exc,
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error."},
    )


# ==============================================================================
# AUTHENTICATION & USER MANAGEMENT ENDPOINTS
# ==============================================================================


@app.post(
    "/users",
    response_model=UserPublic,
    status_code=status.HTTP_201_CREATED,
    tags=["Authentication"],
    summary="Register a new standard operator account",
)
def register_user(payload: UserCreate, session: Session = Depends(get_session)):
    """
    Create a new user with the standard `user` role.
    Hashes the password with bcrypt before database persistence.
    """
    existing = session.exec(select(User).where(User.username == payload.username)).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already registered.",
        )

    new_user = User(
        username=payload.username,
        full_name=payload.full_name,
        role=UserRole.USER,
        hashed_password=hash_password(payload.password),
    )
    session.add(new_user)
    session.commit()
    session.refresh(new_user)

    audit_logger.info(f"USER_REGISTERED | username={new_user.username} | role={new_user.role.value}")
    return new_user


@app.post(
    "/login",
    response_model=Token,
    tags=["Authentication"],
    summary="Authenticate credentials and issue a JWT Bearer token",
    responses={429: {"description": "Too many failed login attempts"}},
)
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_session),
):
    """
    Validate username and bcrypt password hash, returning a signed JWT on success.
    - Identical error messages for unknown usernames and wrong passwords prevent
      account enumeration.
    - After LOGIN_MAX_ATTEMPTS failed attempts within LOGIN_WINDOW_SECONDS, the client
      IP receives 429 Too Many Requests (brute-force protection).
    """
    client_ip = get_client_ip(request)

    if login_limiter.is_blocked(client_ip):
        audit_logger.warning(f"LOGIN_BLOCKED | ip={client_ip} | username={form_data.username}")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again later.",
            headers={"Retry-After": str(settings.LOGIN_WINDOW_SECONDS)},
        )

    user = session.exec(select(User).where(User.username == form_data.username)).first()

    if not user or not verify_password(form_data.password, user.hashed_password):
        login_limiter.register_failure(client_ip)
        audit_logger.warning(f"AUTH_FAILED | ip={client_ip} | username={form_data.username}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    login_limiter.reset(client_ip)
    access_token = create_access_token(username=user.username, role=user.role)
    audit_logger.info(f"AUTH_SUCCESS | ip={client_ip} | username={user.username} | role={user.role.value}")
    return Token(access_token=access_token)


@app.get(
    "/users/me",
    response_model=UserPublic,
    tags=["Users"],
    summary="Get current authenticated user profile",
)
def read_current_user(current_user: User = Depends(get_current_user)):
    """Return profile details for the owner of the active JWT token."""
    return current_user


@app.get(
    "/users",
    response_model=list[UserPublic],
    tags=["Users"],
    summary="List all registered users (Admin only)",
)
def list_users(
    _: User = Depends(require_admin),
    session: Session = Depends(get_session),
):
    """RBAC-protected endpoint accessible exclusively to `admin` users."""
    return session.exec(select(User)).all()


# ==============================================================================
# PROTECTED PARKING RECORDS ENDPOINTS (RBAC + BOLA ENFORCED)
# ==============================================================================


@app.get(
    "/records",
    response_model=list[ParkingRecordPublic],
    tags=["Parking Records"],
    summary="List parking records scoped by role and ownership",
)
def list_records(
    license_plate: Optional[str] = Query(
        default=None,
        description="Filter records by license plate (case-insensitive, hyphen allowed).",
    ),
    active: Optional[bool] = Query(
        default=None,
        description="Filter by parking status: true for currently parked, false for checked out.",
    ),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    """
    Retrieve parking records:
    - `admin` users receive records across all operators.
    - `user` operators receive ONLY records where `owner_id == current_user.id`.
    """
    statement = select(ParkingRecord)

    # Enforce BOLA query scoping for non-admin users
    if current_user.role != UserRole.ADMIN:
        statement = statement.where(ParkingRecord.owner_id == current_user.id)

    if license_plate:
        statement = statement.where(ParkingRecord.license_plate == license_plate.replace("-", "").strip().upper())

    if active is True:
        statement = statement.where(ParkingRecord.exit_time.is_(None))
    elif active is False:
        statement = statement.where(ParkingRecord.exit_time.is_not(None))

    return session.exec(statement).all()


@app.get(
    "/records/{record_id}",
    response_model=ParkingRecordPublic,
    tags=["Parking Records"],
    summary="Get a parking record by ID",
)
def get_record(
    record_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    """Fetch a single parking ticket after verifying BOLA object ownership."""
    record = session.get(ParkingRecord, record_id)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Parking record not found.",
        )

    enforce_record_ownership(record, current_user)
    return record


@app.post(
    "/records",
    response_model=ParkingRecordPublic,
    status_code=status.HTTP_201_CREATED,
    tags=["Parking Records"],
    summary="Register vehicle entry",
)
def create_record(
    payload: ParkingRecordCreate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    """
    Create a new parking record bound automatically to `current_user.id`
    as the immutable resource owner.
    """
    new_record = ParkingRecord(
        license_plate=payload.license_plate,
        model=payload.model,
        color=payload.color,
        owner_id=current_user.id,
    )

    session.add(new_record)
    session.commit()
    session.refresh(new_record)

    audit_logger.info(
        f"RECORD_CREATED | record_id={new_record.id} | plate={new_record.license_plate} | owner={current_user.username}"
    )
    return new_record


@app.patch(
    "/records/{record_id}",
    response_model=ParkingRecordPublic,
    tags=["Parking Records"],
    summary="Partially update a record or register vehicle exit",
)
def update_record(
    record_id: int,
    payload: ParkingRecordUpdate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    """
    Partially update a parking record or process vehicle checkout.
    Enforces BOLA ownership check before mutating state or calculating fees.
    """
    record = session.get(ParkingRecord, record_id)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Parking record not found.",
        )

    enforce_record_ownership(record, current_user)

    update_data = payload.model_dump(exclude_unset=True)

    if "exit_time" in update_data:
        process_vehicle_checkout(record, update_data.pop("exit_time"))

    record.sqlmodel_update(update_data)
    session.add(record)
    session.commit()
    session.refresh(record)

    audit_logger.info(
        f"RECORD_UPDATED | record_id={record.id} | actor={current_user.username} | fee={record.total_fee}"
    )
    return record


@app.delete(
    "/records/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["Parking Records"],
    summary="Delete a parking record (Admin only)",
)
def delete_record(
    record_id: int,
    current_user: User = Depends(require_admin),
    session: Session = Depends(get_session),
):
    """
    Permanently remove a parking record.
    RBAC (OWASP API5 - Broken Function Level Authorization): only `admin` users may
    delete; standard operators receive 403 even for records they created themselves.
    """
    record = session.get(ParkingRecord, record_id)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Parking record not found.",
        )

    session.delete(record)
    session.commit()

    audit_logger.info(
        f"RECORD_DELETED | record_id={record_id} | actor={current_user.username}"
    )
    return None
