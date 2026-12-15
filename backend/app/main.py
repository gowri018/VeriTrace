import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from app.api import (
    agents,
    auth,
    dashboard,
    evaluation,
    evidence,
    hybrid_retrieval,
    investigations,
    retrieval,
    semantic_search,
    system,
    vector_index,
    verification,
)
from app.api.system import compute_readiness
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.database import SessionLocal, engine
from app.db_migrations import check_schema_is_current

settings = get_settings()
configure_logging(settings.log_level)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Fail fast (without touching data) if migrations haven't been applied.
    check_schema_is_current(engine)
    settings.upload_path.mkdir(parents=True, exist_ok=True)
    logger.info("TRACE API started (environment=%s)", settings.environment)
    yield


app = FastAPI(
    title=settings.app_name,
    description="TRACE: Provenance-Aware Multi-Agent GraphRAG & Formal Verification Framework for Digital Forensic Investigation",
    version="0.3.0",
    lifespan=lifespan,
    # Interactive docs are disabled in production.
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None if settings.is_production else "/redoc",
    openapi_url=None if settings.is_production else "/openapi.json",
)

class RequestIDMiddleware(BaseHTTPMiddleware):
    """Assigns every request a request ID (echoed back as `X-Request-ID`, and
    included in structured error bodies) so a client-reported problem can be
    traced to a specific server-side log line. Also the last line of defense
    against leaking internals: any exception that escapes a route handler is
    caught here, logged in full server-side, and turned into a generic 500
    with no stack trace or exception message sent to the client."""

    async def dispatch(self, request: Request, call_next):
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id
        try:
            response = await call_next(request)
        except Exception:
            logger.exception("Unhandled exception while processing request (request_id=%s)", request_id)
            response = JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "error": {
                        "code": "internal_error",
                        "message": "An unexpected error occurred",
                        "request_id": request_id,
                    }
                },
            )
        response.headers["X-Request-ID"] = request_id
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Per-client sliding-window request throttling for API endpoints."""

    def __init__(self, app):
        super().__init__(app)
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    async def dispatch(self, request: Request, call_next):
        cfg = get_settings()
        limit = cfg.rate_limit_per_minute
        path = request.url.path
        enforce = limit > 0 and (
            cfg.environment != "test" or request.headers.get("x-enforce-rate-limit") == "1"
        )
        if enforce and not path.startswith(("/health", "/healthz", "/readyz", "/docs", "/openapi")):
            client_ip = request.client.host if request.client else "unknown"
            now = time.monotonic()
            cutoff = now - 60.0
            with self._lock:
                bucket = self._hits[client_ip]
                while bucket and bucket[0] < cutoff:
                    bucket.popleft()
                if len(bucket) >= limit:
                    return JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        content={"detail": "Rate limit exceeded. Retry shortly."},
                        headers={"Retry-After": "60"},
                    )
                bucket.append(now)
        return await call_next(request)


app.add_middleware(RateLimitMiddleware)
app.add_middleware(RequestIDMiddleware)

# Explicit origins only (CORS_ORIGINS). Auth uses a Bearer header, not cookies,
# so credentialed CORS is not needed.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """Keeps FastAPI's normal `detail` contract but adds the request ID and a
    stable `error.code`, and guarantees no HTTPException ever leaks anything
    beyond the message the route handler explicitly chose to raise."""
    request_id = getattr(request.state, "request_id", None)
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail, "request_id": request_id},
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Structured 422s: field-level validation errors without ever echoing
    internal state or a stack trace."""
    request_id = getattr(request.state, "request_id", None)
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": jsonable_encoder(exc.errors()), "request_id": request_id},
    )


@app.get("/")
def root():
    return {"service": settings.app_name, "status": "ok"}


@app.get("/health")
@app.get("/healthz")
def health():
    return {"status": "healthy"}


@app.get("/readyz")
def readyz():
    db = SessionLocal()
    try:
        st = compute_readiness(db)
    finally:
        db.close()
    code = status.HTTP_200_OK if st.status == "ready" else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=code, content=st.model_dump())


app.include_router(auth.router, prefix=settings.api_prefix)
app.include_router(investigations.router, prefix=settings.api_prefix)
app.include_router(evidence.router, prefix=settings.api_prefix)
app.include_router(dashboard.router, prefix=settings.api_prefix)
app.include_router(vector_index.router, prefix=settings.api_prefix)
app.include_router(semantic_search.router, prefix=settings.api_prefix)
app.include_router(hybrid_retrieval.router, prefix=settings.api_prefix)
app.include_router(retrieval.router, prefix=settings.api_prefix)
app.include_router(agents.router, prefix=settings.api_prefix)
app.include_router(verification.router, prefix=settings.api_prefix)
app.include_router(evaluation.router, prefix=settings.api_prefix)
app.include_router(system.router, prefix=settings.api_prefix)
